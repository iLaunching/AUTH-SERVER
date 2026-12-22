"""Reconcile SMS delivery status from provider APIs and AWS CloudWatch logs."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone

import boto3
import httpx
import structlog
from botocore.exceptions import ClientError
from sqlalchemy import text

from config.database import async_session_maker

from .delivery_receipts import normalize_delivery_status, store_delivery_event
from .settings import get_identity_settings

logger = structlog.get_logger()

_TERMINAL = (
    "delivered",
    "delivery_failed",
    "sending_failed",
    "delivery_unconfirmed",
    "carrier_accepted",
)

_aws_account_id: str | None = None


def _aws_client(service: str):
    settings = get_identity_settings()
    return boto3.client(
        service,
        aws_access_key_id=settings.aws_access_key_id or None,
        aws_secret_access_key=settings.aws_secret_access_key or None,
        region_name=settings.aws_region,
    )


async def _pending_attempts() -> list[dict]:
    if not async_session_maker:
        return []
    async with async_session_maker() as session:
        result = await session.execute(
            text(
                """
                SELECT provider, provider_message_id, created_at, delivery_status
                FROM phone_verification_attempts
                WHERE provider_message_id IS NOT NULL
                  AND provider IN ('telnyx', 'twilio', 'plivo', 'aws_sns')
                  AND created_at >= NOW() - INTERVAL '72 hours'
                  AND (
                        delivery_status IS NULL
                        OR delivery_status <> ALL(:terminal)
                  )
                ORDER BY created_at DESC
                LIMIT 100
                """
            ),
            {"terminal": list(_TERMINAL)},
        )
        return [dict(row) for row in result.mappings().all()]


async def _telnyx_status(client: httpx.AsyncClient, message_id: str) -> tuple[str | None, str | None]:
    settings = get_identity_settings()
    if not settings.telnyx_api_key:
        return None, None
    response = await client.get(
        f"https://api.telnyx.com/v2/messages/{message_id}",
        headers={"Authorization": f"Bearer {settings.telnyx_api_key}"},
    )
    if not response.is_success:
        return None, None
    data = response.json().get("data") or {}
    recipients = data.get("to") or []
    status_value = None
    if recipients and isinstance(recipients[0], dict):
        status_value = recipients[0].get("status")
    errors = data.get("errors") or []
    error = None
    if isinstance(errors, list) and errors and isinstance(errors[0], dict):
        error = " ".join(
            str(errors[0].get(key) or "") for key in ("code", "title", "detail")
        ).strip() or None
    return status_value, error


async def _twilio_status(client: httpx.AsyncClient, message_id: str) -> tuple[str | None, str | None]:
    settings = get_identity_settings()
    if not settings.twilio_account_sid or not settings.twilio_auth_token:
        return None, None
    response = await client.get(
        f"https://api.twilio.com/2010-04-01/Accounts/{settings.twilio_account_sid}/Messages/{message_id}.json",
        auth=(settings.twilio_account_sid, settings.twilio_auth_token),
    )
    if not response.is_success:
        return None, None
    data = response.json()
    error_code = data.get("error_code")
    error_message = data.get("error_message")
    error = " ".join(str(part) for part in (error_code, error_message) if part) or None
    return data.get("status"), error


async def _plivo_status(client: httpx.AsyncClient, message_id: str) -> tuple[str | None, str | None]:
    settings = get_identity_settings()
    if not settings.plivo_auth_id or not settings.plivo_auth_token:
        return None, None
    response = await client.get(
        f"https://api.plivo.com/v1/Account/{settings.plivo_auth_id}/Message/{message_id}/",
        auth=(settings.plivo_auth_id, settings.plivo_auth_token),
    )
    if not response.is_success:
        return None, None
    data = response.json()
    error_code = str(data.get("error_code") or "").strip()
    error = f"ErrorCode {error_code}" if error_code and error_code != "000" else None
    return data.get("message_state"), error


def _aws_log_groups(account_id: str) -> tuple[str, str]:
    region = get_identity_settings().aws_region
    success = f"sns/{region}/{account_id}/DirectPublishToPhoneNumber"
    return success, f"{success}/Failure"


def _lookup_aws_delivery(message_id: str, created_at: datetime | None) -> tuple[str | None, str | None, datetime | None]:
    global _aws_account_id
    if _aws_account_id is None:
        _aws_account_id = _aws_client("sts").get_caller_identity()["Account"]

    logs = _aws_client("logs")
    start = created_at or (datetime.now(timezone.utc) - timedelta(hours=72))
    if start.tzinfo is None:
        start = start.replace(tzinfo=timezone.utc)
    start_ms = int((start - timedelta(minutes=5)).timestamp() * 1000)

    success_group, failure_group = _aws_log_groups(_aws_account_id)
    for group in (failure_group, success_group):
        try:
            response = logs.filter_log_events(
                logGroupName=group,
                startTime=start_ms,
                filterPattern=f'"{message_id}"',
                limit=5,
            )
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "ResourceNotFoundException":
                continue
            raise
        for event in response.get("events") or []:
            try:
                payload = json.loads(event.get("message") or "{}")
            except json.JSONDecodeError:
                continue
            notification = payload.get("notification") or {}
            if str(notification.get("messageId") or "") != message_id:
                continue
            delivery = payload.get("delivery") or {}
            raw_status = str(payload.get("status") or "").upper()
            provider_response = str(delivery.get("providerResponse") or "").strip() or None
            occurred = datetime.fromtimestamp(event.get("timestamp", 0) / 1000, tz=timezone.utc)
            if raw_status == "FAILURE":
                return "delivery_failed", provider_response, occurred
            if raw_status == "SUCCESS":
                if delivery.get("dwellTimeMsUntilDeviceAck") is not None:
                    return "delivered", provider_response, occurred
                return "carrier_accepted", provider_response, occurred
    return None, None, None


async def reconcile_delivery_statuses() -> int:
    attempts = await _pending_attempts()
    if not attempts:
        return 0

    updated = 0
    async with httpx.AsyncClient(timeout=10.0) as client:
        for attempt in attempts:
            provider = attempt["provider"]
            message_id = attempt["provider_message_id"]
            occurred_at = None
            try:
                if provider == "telnyx":
                    status_value, error = await _telnyx_status(client, message_id)
                elif provider == "twilio":
                    status_value, error = await _twilio_status(client, message_id)
                elif provider == "plivo":
                    status_value, error = await _plivo_status(client, message_id)
                elif provider == "aws_sns":
                    status_value, error, occurred_at = await asyncio.to_thread(
                        _lookup_aws_delivery,
                        message_id,
                        attempt.get("created_at"),
                    )
                else:
                    continue
            except Exception as exc:
                logger.warning(
                    "sms_delivery_poll_failed",
                    provider=provider,
                    message_id=message_id,
                    error=str(exc),
                )
                continue

            normalized = normalize_delivery_status(status_value)
            if not normalized or normalized == attempt.get("delivery_status"):
                continue
            result = await store_delivery_event(
                provider=provider,
                event_id=f"poll:{message_id}:{normalized}",
                message_id=message_id,
                event_type="status_poll",
                delivery_status=normalized,
                delivery_error=error,
                occurred_at=occurred_at,
            )
            if result.get("recorded"):
                updated += 1
    return updated


async def delivery_poll_loop() -> None:
    settings = get_identity_settings()
    if not settings.delivery_poll_enabled:
        return
    while True:
        try:
            await reconcile_delivery_statuses()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("sms_delivery_poll_cycle_failed", error=str(exc))
        await asyncio.sleep(settings.delivery_poll_interval_seconds)
