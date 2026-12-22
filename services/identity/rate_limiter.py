"""Redis-backed rate limiting for identity endpoints."""

from __future__ import annotations

import structlog
from fastapi import HTTPException, status

from .redis_helpers import incr_with_ttl, keys as redis_keys
from .settings import get_identity_settings

logger = structlog.get_logger()


async def _increment(key: str, ttl_seconds: int, limit: int, *, code: str, message: str, label: str) -> None:
    try:
        count = await incr_with_ttl(key, ttl_seconds)
    except Exception as exc:
        logger.error("[RateLimit] Redis error — failing open", scope=label, error=str(exc))
        return
    if count > limit:
        logger.warning("[RateLimit] exceeded", scope=label, count=count, limit=limit)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={"error": message, "code": code},
        )


async def check_send_limits(ip: str | None, phone: str | None, user_id: str | None = None) -> None:
    """Limit requests that ask the provider to send an SMS."""
    s = get_identity_settings()
    keys = redis_keys()
    if ip:
        await _increment(
            keys.rate_ip(ip, "send"),
            s.ttl_rate_limit_ip,
            s.rate_limit_ip_max,
            code="RATE_LIMIT_IP",
            message="Too many requests. Try again later.",
            label="send_ip",
        )
    if user_id:
        await _increment(
            keys.rate_user(user_id, "send"),
            s.ttl_rate_limit_user,
            s.rate_limit_user_max,
            code="RATE_LIMIT_USER",
            message="Too many requests. Try again later.",
            label="send_user",
        )
    if phone:
        await _increment(
            keys.rate_phone(phone),
            s.ttl_rate_limit_phone,
            s.rate_limit_phone_max_per_day,
            code="RATE_LIMIT_PHONE",
            message="Too many attempts for this number. Try again tomorrow.",
            label="send_phone",
        )


async def check_confirm_limits(ip: str | None, user_id: str | None = None) -> None:
    """Limit code submissions separately from SMS sends."""
    s = get_identity_settings()
    keys = redis_keys()
    if ip:
        await _increment(
            keys.rate_ip(ip, "confirm"),
            s.ttl_rate_limit_ip,
            s.rate_limit_confirm_ip_max,
            code="RATE_LIMIT_IP",
            message="Too many requests. Try again later.",
            label="confirm_ip",
        )
    if user_id:
        await _increment(
            keys.rate_user(user_id, "confirm"),
            s.ttl_rate_limit_user,
            s.rate_limit_confirm_user_max,
            code="RATE_LIMIT_USER",
            message="Too many requests. Try again later.",
            label="confirm_user",
        )


async def check_lookup_limits(ip: str | None, user_id: str | None = None) -> None:
    """Limit phone lookups separately from SMS sends."""
    s = get_identity_settings()
    keys = redis_keys()
    if ip:
        await _increment(
            keys.rate_ip(ip, "lookup"),
            s.ttl_rate_limit_ip,
            s.rate_limit_lookup_ip_max,
            code="RATE_LIMIT_IP",
            message="Too many requests. Try again later.",
            label="lookup_ip",
        )
    if user_id:
        await _increment(
            keys.rate_user(user_id, "lookup"),
            s.ttl_rate_limit_user,
            s.rate_limit_lookup_user_max,
            code="RATE_LIMIT_USER",
            message="Too many requests. Try again later.",
            label="lookup_user",
        )


async def check_limits(ip: str | None, phone: str | None, user_id: str | None = None) -> None:
    """Compatibility wrapper for SMS send limits."""
    await check_send_limits(ip, phone, user_id)
