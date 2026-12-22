"""Store SMS provider acceptance and delivery receipts for Telnyx, Twilio, Plivo, and AWS SNS."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import time
from datetime import datetime, timezone
from urllib.parse import parse_qsl

import structlog
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import HTTPException, status
from sqlalchemy import text

from config.database import async_session_maker

from .settings import get_identity_settings

logger = structlog.get_logger()

_SIGNATURE_TOLERANCE_SECONDS = 300
_MAX_WEBHOOK_BYTES = 256 * 1024

_TERMINAL_STATUSES = {
    "delivered",
    "delivery_failed",
    "sending_failed",
    "delivery_unconfirmed",
    "carrier_accepted",
    "undelivered",
    "failed",
}

_STATUS_RANK = {
    "accepted": 1,
    "queued": 1,
    "sending": 2,
    "sent": 3,
    "webhook_delivered": 3,
    "carrier_accepted": 8,
    "delivered": 10,
    "delivery_failed": 10,
    "sending_failed": 10,
    "delivery_unconfirmed": 10,
    "undelivered": 10,
    "failed": 10,
}

_STATUS_ALIASES = {
    "undelivered": "delivery_failed",
    "failed": "sending_failed",
    "rejected": "sending_failed",
    "canceled": "sending_failed",
    "cancelled": "sending_failed",
    "read": "delivered",
    "success": "delivered",
    "failure": "delivery_failed",
}


def normalize_delivery_status(value: str | None) -> str | None:
    if not value:
        return None
    status_value = str(value).strip().lower()
    return _STATUS_ALIASES.get(status_value, status_value) or None


def callback_url(provider: str) -> str | None:
    base = get_identity_settings().sms_delivery_webhook_base_url
    if not base:
        return None
    return f"{base}/api/v1/identity/webhooks/{provider}"


def _parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _phone_tail(phone: str | None) -> str:
    digits = "".join(c for c in (phone or "") if c.isdigit())
    return digits[-4:] if len(digits) >= 4 else "****"


def verify_telnyx_signature(raw_body: bytes, signature: str | None, timestamp: str | None) -> None:
    public_key = get_identity_settings().telnyx_public_key
    if not public_key:
        logger.error("telnyx_webhook_rejected", reason="TELNYX_PUBLIC_KEY is not configured")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"error": "Delivery webhook is not configured.", "code": "WEBHOOK_NOT_CONFIGURED"},
        )
    if not signature or not timestamp:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"error": "Missing webhook signature.", "code": "WEBHOOK_SIGNATURE_MISSING"},
        )
    try:
        sent_at = int(timestamp)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"error": "Invalid webhook timestamp.", "code": "WEBHOOK_TIMESTAMP_INVALID"},
        )
    if abs(time.time() - sent_at) > _SIGNATURE_TOLERANCE_SECONDS:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"error": "Webhook timestamp is outside the allowed window.", "code": "WEBHOOK_TIMESTAMP_EXPIRED"},
        )

    try:
        key_bytes = base64.b64decode(public_key, validate=True)
        signature_bytes = base64.b64decode(signature, validate=True)
        verifier = Ed25519PublicKey.from_public_bytes(key_bytes)
        verifier.verify(signature_bytes, timestamp.encode("utf-8") + b"|" + raw_body)
    except (InvalidSignature, ValueError, binascii.Error):
        logger.warning("telnyx_webhook_rejected", reason="invalid signature")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"error": "Invalid webhook signature.", "code": "WEBHOOK_SIGNATURE_INVALID"},
        )


def _recipient_status(payload: dict) -> tuple[str | None, str | None]:
    recipients = payload.get("to") or []
    recipient_status = None
    phone = None
    if isinstance(recipients, list) and recipients and isinstance(recipients[0], dict):
        recipient_status = recipients[0].get("status")
        phone = recipients[0].get("phone_number")
    return (str(recipient_status) if recipient_status else None), phone


def _error_summary(payload: dict) -> str | None:
    errors = payload.get("errors") or []
    if not isinstance(errors, list) or not errors:
        return None
    parts: list[str] = []
    for error in errors[:3]:
        if not isinstance(error, dict):
            continue
        code = str(error.get("code") or "").strip()
        title = str(error.get("title") or "").strip()
        detail = str(error.get("detail") or "").strip()
        text_value = " ".join(part for part in (code, title, detail) if part)
        if text_value:
            parts.append(text_value)
    summary = "; ".join(parts).strip()
    return summary[:1000] or None


async def record_provider_acceptance(
    *,
    request_id: str,
    provider: str,
    message_id: str | None,
) -> None:
    """Attach the provider message ID to the attempt and apply any earlier receipt."""
    if not async_session_maker or not message_id:
        return
    try:
        async with async_session_maker() as session:
            await session.execute(
                text(
                    """
                    UPDATE phone_verification_attempts
                    SET provider = :provider,
                        provider_message_id = :message_id,
                        delivery_status = COALESCE(delivery_status, 'accepted'),
                        delivery_updated_at = NOW()
                    WHERE request_id = :request_id
                    """
                ),
                {"provider": provider, "message_id": message_id, "request_id": request_id},
            )
            earlier = await session.execute(
                text(
                    """
                    SELECT delivery_status, delivery_error, occurred_at
                    FROM sms_delivery_events
                    WHERE provider = :provider
                      AND provider_message_id = :message_id
                      AND delivery_status IS NOT NULL
                    ORDER BY
                        CASE WHEN delivery_status = ANY(:terminal) THEN 1 ELSE 0 END DESC,
                        occurred_at DESC NULLS LAST,
                        received_at DESC
                    LIMIT 1
                    """
                ),
                {
                    "provider": provider,
                    "message_id": message_id,
                    "terminal": list(_TERMINAL_STATUSES),
                },
            )
            event = earlier.mappings().first()
            if event:
                await _apply_status(
                    session,
                    provider=provider,
                    message_id=message_id,
                    delivery_status=event["delivery_status"],
                    delivery_error=event["delivery_error"],
                    occurred_at=event["occurred_at"],
                )
            await session.commit()
    except Exception as exc:
        logger.error(
            "sms_provider_acceptance_not_recorded",
            request_id=request_id,
            provider=provider,
            error=str(exc),
        )


async def _apply_status(
    session,
    *,
    provider: str,
    message_id: str,
    delivery_status: str,
    delivery_error: str | None,
    occurred_at: datetime | None,
) -> int:
    """Update matching attempts unless a newer or final receipt is already stored."""
    new_rank = _STATUS_RANK.get(delivery_status, 0)
    result = await session.execute(
        text(
            """
            UPDATE phone_verification_attempts
            SET delivery_status = :delivery_status,
                delivery_error = :delivery_error,
                delivery_updated_at = NOW(),
                delivery_occurred_at = COALESCE(:occurred_at, delivery_occurred_at)
            WHERE provider = :provider
              AND provider_message_id = :message_id
              AND (
                    delivery_status IS NULL
                    OR delivery_status = 'accepted'
                    OR (
                        delivery_status <> ALL(:terminal)
                        AND :new_rank >= CASE delivery_status
                            WHEN 'queued' THEN 1
                            WHEN 'sending' THEN 2
                            WHEN 'sent' THEN 3
                            WHEN 'webhook_delivered' THEN 3
                            ELSE 0
                        END
                    )
                    OR (
                        delivery_status = ANY(:terminal)
                        AND :delivery_status = ANY(:terminal)
                        AND delivery_status <> 'delivered'
                        AND (
                            :delivery_status = 'delivered'
                            OR (
                                delivery_occurred_at IS NOT NULL
                                AND :occurred_at IS NOT NULL
                                AND :occurred_at >= delivery_occurred_at
                            )
                        )
                    )
              )
            """
        ),
        {
            "delivery_status": delivery_status,
            "delivery_error": delivery_error,
            "occurred_at": occurred_at,
            "provider": provider,
            "message_id": message_id,
            "terminal": list(_TERMINAL_STATUSES),
            "new_rank": new_rank,
        },
    )
    return int(result.rowcount or 0)


async def store_delivery_event(
    *,
    provider: str,
    event_id: str,
    message_id: str,
    event_type: str,
    delivery_status: str | None,
    delivery_error: str | None,
    occurred_at: datetime | None,
    phone: str | None = None,
) -> dict:
    delivery_status = normalize_delivery_status(delivery_status)
    if not async_session_maker:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"error": "Database unavailable.", "code": "DB_UNAVAILABLE"},
        )

    async with async_session_maker() as session:
        inserted = await session.execute(
            text(
                """
                INSERT INTO sms_delivery_events
                    (provider, event_id, provider_message_id, event_type,
                     delivery_status, delivery_error, occurred_at)
                VALUES
                    (:provider, :event_id, :message_id, :event_type,
                     :delivery_status, :delivery_error, :occurred_at)
                ON CONFLICT (provider, event_id) DO NOTHING
                RETURNING id
                """
            ),
            {
                "provider": provider,
                "event_id": event_id,
                "message_id": message_id,
                "event_type": event_type,
                "delivery_status": delivery_status,
                "delivery_error": delivery_error,
                "occurred_at": occurred_at,
            },
        )
        is_new = inserted.first() is not None
        updated = 0
        if is_new and delivery_status:
            updated = await _apply_status(
                session,
                provider=provider,
                message_id=message_id,
                delivery_status=delivery_status,
                delivery_error=delivery_error,
                occurred_at=occurred_at,
            )
        await session.commit()

    if is_new:
        logger.info(
            "sms_delivery_receipt",
            provider=provider,
            event_type=event_type,
            message_id=message_id,
            delivery_status=delivery_status,
            delivery_error=delivery_error,
            phone_tail=_phone_tail(phone),
            attempts_updated=updated,
        )
    return {"received": True, "recorded": is_new}


def _check_webhook_size(raw_body: bytes) -> None:
    if len(raw_body) > _MAX_WEBHOOK_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail={"error": "Webhook payload is too large.", "code": "WEBHOOK_TOO_LARGE"},
        )


def _form_pairs(raw_body: bytes) -> list[tuple[str, str]]:
    try:
        return parse_qsl(raw_body.decode("utf-8"), keep_blank_values=True)
    except UnicodeDecodeError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"error": "Invalid webhook payload.", "code": "WEBHOOK_INVALID"},
        )


def _form_dict(pairs: list[tuple[str, str]]) -> dict[str, str]:
    values: dict[str, str] = {}
    for key, value in pairs:
        values[key] = value
    return values


def _reject_signature(provider: str) -> None:
    logger.warning("sms_delivery_webhook_rejected", provider=provider, reason="invalid signature")
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail={"error": "Invalid webhook signature.", "code": "WEBHOOK_SIGNATURE_INVALID"},
    )


def _require_callback_url(provider: str) -> str:
    url = callback_url(provider)
    if not url:
        logger.error(
            "sms_delivery_webhook_rejected",
            provider=provider,
            reason="SMS_DELIVERY_WEBHOOK_BASE_URL is not configured",
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"error": "Delivery webhook is not configured.", "code": "WEBHOOK_NOT_CONFIGURED"},
        )
    return url


def verify_twilio_signature(raw_body: bytes, signature: str | None) -> list[tuple[str, str]]:
    _check_webhook_size(raw_body)
    settings = get_identity_settings()
    url = _require_callback_url("twilio")
    if not settings.twilio_auth_token:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"error": "Delivery webhook is not configured.", "code": "WEBHOOK_NOT_CONFIGURED"},
        )
    if not signature:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"error": "Missing webhook signature.", "code": "WEBHOOK_SIGNATURE_MISSING"},
        )
    pairs = _form_pairs(raw_body)
    signed = url + "".join(key + value for key, value in sorted(pairs, key=lambda item: item[0]))
    expected = base64.b64encode(
        hmac.new(settings.twilio_auth_token.encode("utf-8"), signed.encode("utf-8"), hashlib.sha1).digest()
    ).decode("ascii")
    if not hmac.compare_digest(expected, signature):
        _reject_signature("twilio")
    return pairs


def verify_plivo_signature(
    raw_body: bytes,
    headers: dict[str, str],
) -> list[tuple[str, str]]:
    _check_webhook_size(raw_body)
    settings = get_identity_settings()
    url = _require_callback_url("plivo")
    if not settings.plivo_auth_token:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"error": "Delivery webhook is not configured.", "code": "WEBHOOK_NOT_CONFIGURED"},
        )
    pairs = _form_pairs(raw_body)
    token = settings.plivo_auth_token.encode("utf-8")

    def matches(expected: str, supplied: str | None) -> bool:
        if not supplied:
            return False
        return any(hmac.compare_digest(expected, candidate.strip()) for candidate in supplied.split(","))

    # V3 signs the callback URL, the posted fields, and the nonce.
    # V2 signs only the URL and nonce, so it does not authenticate the status fields.
    v3_nonce = headers.get("x-plivo-signature-v3-nonce")
    signatures = [
        headers.get("x-plivo-signature-v3"),
        headers.get("x-plivo-signature-ma-v3"),
    ]
    if not v3_nonce or not any(signatures):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"error": "Missing webhook signature.", "code": "WEBHOOK_SIGNATURE_MISSING"},
        )

    assembled = url + "".join(key + value for key, value in sorted(pairs, key=lambda item: item[0]))
    expected = base64.b64encode(
        hmac.new(token, (assembled + v3_nonce).encode("utf-8"), hashlib.sha256).digest()
    ).decode("ascii")
    if any(matches(expected, supplied) for supplied in signatures):
        return pairs
    _reject_signature("plivo")
    return pairs


async def handle_twilio_webhook(pairs: list[tuple[str, str]]) -> dict:
    form = _form_dict(pairs)
    message_id = form.get("MessageSid") or form.get("SmsSid") or ""
    delivery_status = form.get("MessageStatus") or form.get("SmsStatus") or ""
    if not message_id or not delivery_status:
        return {"received": True, "recorded": False}
    error_code = (form.get("ErrorCode") or "").strip()
    error_message = (form.get("ErrorMessage") or "").strip()
    delivery_error = " ".join(part for part in (error_code, error_message) if part) or None
    normalized = normalize_delivery_status(delivery_status) or delivery_status
    return await store_delivery_event(
        provider="twilio",
        event_id=f"{message_id}:{normalized}",
        message_id=message_id,
        event_type="status_callback",
        delivery_status=delivery_status,
        delivery_error=delivery_error,
        occurred_at=None,
        phone=form.get("To"),
    )


async def handle_plivo_webhook(pairs: list[tuple[str, str]]) -> dict:
    form = _form_dict(pairs)
    message_id = form.get("MessageUUID") or ""
    delivery_status = form.get("Status") or ""
    if not message_id or not delivery_status:
        return {"received": True, "recorded": False}
    error_code = (form.get("ErrorCode") or "").strip()
    normalized = normalize_delivery_status(delivery_status) or delivery_status
    return await store_delivery_event(
        provider="plivo",
        event_id=f"{message_id}:{normalized}",
        message_id=message_id,
        event_type="status_callback",
        delivery_status=delivery_status,
        delivery_error=f"ErrorCode {error_code}" if error_code and error_code != "000" else None,
        occurred_at=None,
        phone=form.get("To"),
    )


async def handle_telnyx_webhook(raw_body: bytes) -> dict:
    if len(raw_body) > _MAX_WEBHOOK_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail={"error": "Webhook payload is too large.", "code": "WEBHOOK_TOO_LARGE"},
        )
    try:
        body = json.loads(raw_body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"error": "Invalid webhook payload.", "code": "WEBHOOK_INVALID"},
        )

    data = body.get("data") if isinstance(body, dict) else None
    if not isinstance(data, dict):
        return {"received": True, "recorded": False}

    event_type = str(data.get("event_type") or "")
    event_id = str(data.get("id") or "")
    payload = data.get("payload") if isinstance(data.get("payload"), dict) else {}
    message_id = str(payload.get("id") or "")

    if event_type not in {"message.sent", "message.finalized"} or not event_id or not message_id:
        return {"received": True, "recorded": False}
    if payload.get("direction") not in (None, "outbound"):
        return {"received": True, "recorded": False}

    delivery_status, phone = _recipient_status(payload)
    if event_type == "message.sent" and not delivery_status:
        delivery_status = "sent"
    delivery_error = _error_summary(payload)
    occurred_at = _parse_time(data.get("occurred_at")) or _parse_time(payload.get("completed_at"))

    return await store_delivery_event(
        provider="telnyx",
        event_id=event_id,
        message_id=message_id,
        event_type=event_type,
        delivery_status=delivery_status,
        delivery_error=delivery_error,
        occurred_at=occurred_at,
        phone=phone,
    )
