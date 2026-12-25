"""APNs HTTP/2 sender. Missing credentials skip delivery without failing chat."""

from __future__ import annotations

import os
import time
from typing import Any, Optional

import httpx
import jwt
import structlog

logger = structlog.get_logger()

_cached_jwt: tuple[str, float] | None = None


def apns_configured() -> bool:
    return bool(
        os.getenv("APNS_KEY_ID")
        and os.getenv("APNS_TEAM_ID")
        and os.getenv("APNS_BUNDLE_ID")
        and (os.getenv("APNS_AUTH_KEY") or os.getenv("APNS_AUTH_KEY_PATH"))
    )


def _auth_key() -> str:
    inline = (os.getenv("APNS_AUTH_KEY") or "").strip()
    if inline:
        return inline.replace("\\n", "\n")
    path = (os.getenv("APNS_AUTH_KEY_PATH") or "").strip()
    if not path:
        return ""
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def _provider_token() -> str:
    global _cached_jwt
    now = time.time()
    if _cached_jwt and _cached_jwt[1] > now + 60:
        return _cached_jwt[0]
    token = jwt.encode(
        {"iss": os.environ["APNS_TEAM_ID"], "iat": int(now)},
        _auth_key(),
        algorithm="ES256",
        headers={"alg": "ES256", "kid": os.environ["APNS_KEY_ID"]},
    )
    _cached_jwt = (token, now + 3000)
    return token


def _host(environment: str) -> str:
    sandbox = environment == "sandbox" or os.getenv("APNS_USE_SANDBOX", "").lower() in {
        "1",
        "true",
        "yes",
    }
    return "api.sandbox.push.apple.com" if sandbox else "api.push.apple.com"


async def send_push(
    *,
    token: str,
    environment: str,
    title: str,
    body: str,
    room_id: str,
    kind: str,
    sender_id: Optional[str] = None,
    collapse_id: Optional[str] = None,
) -> str:
    """Return 'ok', 'unregistered', 'skipped', or 'error'."""
    if not apns_configured():
        logger.info("apns_skipped", reason="credentials_missing")
        return "skipped"

    payload: dict[str, Any] = {
        "aps": {
            "alert": {"title": title, "body": body},
            "sound": "default",
            "mutable-content": 1,
            "content-available": 1,
            "thread-id": room_id,
        },
        "room_id": room_id,
        "kind": kind,
    }
    cleaned_sender = (sender_id or "").strip()
    if cleaned_sender:
        payload["sender_id"] = cleaned_sender
    headers = {
        "authorization": f"bearer {_provider_token()}",
        "apns-topic": os.environ["APNS_BUNDLE_ID"],
        "apns-push-type": "alert",
        "apns-priority": "10",
        "apns-collapse-id": (collapse_id or room_id)[:64],
    }
    url = f"https://{_host(environment)}/3/device/{token}"
    try:
        async with httpx.AsyncClient(http2=True, timeout=10.0) as client:
            response = await client.post(url, json=payload, headers=headers)
    except Exception as exc:
        logger.warning("apns_send_failed", error=str(exc))
        return "error"

    if response.status_code == 200:
        return "ok"
    reason = ""
    try:
        reason = str(response.json().get("reason") or "")
    except Exception:
        reason = response.text[:120]
    if response.status_code == 410 or reason in {"Unregistered", "BadDeviceToken", "ExpiredToken"}:
        logger.info("apns_token_unregistered", status=response.status_code, reason=reason)
        return "unregistered"
    logger.warning("apns_rejected", status=response.status_code, reason=reason)
    return "error"
