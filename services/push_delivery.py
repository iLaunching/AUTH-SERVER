"""Register APNs tokens and deliver invite/message wake-ups."""

from __future__ import annotations

import json
import uuid
from typing import Iterable

import structlog
from sqlalchemy import text

from config.database import REDIS_URL, async_session_maker
from services.apns import send_push

logger = structlog.get_logger()

PUSH_JOBS_KEY = "sma:push:jobs"
_DELETED = "__deleted__"


async def upsert_push_token(
    *,
    user_id: str,
    device_id: str,
    token: str,
    platform: str,
    environment: str,
) -> None:
    if async_session_maker is None:
        raise RuntimeError("database unavailable")
    async with async_session_maker() as db:
        await db.execute(
            text(
                "DELETE FROM push_tokens WHERE token = :token OR (user_id = CAST(:user_id AS uuid) AND device_id = :device_id)"
            ),
            {"token": token, "user_id": user_id, "device_id": device_id},
        )
        await db.execute(
            text(
                """
                INSERT INTO push_tokens (id, user_id, device_id, token, platform, environment, updated_at, created_at)
                VALUES (CAST(:id AS uuid), CAST(:user_id AS uuid), :device_id, :token, :platform, :environment, NOW(), NOW())
                """
            ),
            {
                "id": str(uuid.uuid4()),
                "user_id": user_id,
                "device_id": device_id,
                "token": token,
                "platform": platform or "ios",
                "environment": environment or "production",
            },
        )
        await db.commit()


async def delete_push_token(*, user_id: str, token: str) -> None:
    if async_session_maker is None:
        return
    async with async_session_maker() as db:
        await db.execute(
            text("DELETE FROM push_tokens WHERE user_id = CAST(:user_id AS uuid) AND token = :token"),
            {"user_id": user_id, "token": token},
        )
        await db.commit()


async def delete_token_value(token: str) -> None:
    if async_session_maker is None:
        return
    async with async_session_maker() as db:
        await db.execute(text("DELETE FROM push_tokens WHERE token = :token"), {"token": token})
        await db.commit()


async def tokens_for_users(user_ids: Iterable[str]) -> list[dict[str, str]]:
    ids = [uid for uid in user_ids if uid and uid != _DELETED]
    if not ids or async_session_maker is None:
        return []
    params = {f"id{i}": uid for i, uid in enumerate(ids)}
    placeholders = ", ".join(f"CAST(:id{i} AS uuid)" for i in range(len(ids)))
    try:
        async with async_session_maker() as db:
            result = await db.execute(
                text(
                    f"""
                    SELECT user_id::text, device_id, token, environment
                    FROM push_tokens
                    WHERE user_id IN ({placeholders})
                    """
                ),
                params,
            )
            return [dict(row._mapping) for row in result]
    except Exception as exc:
        logger.warning("push_token_lookup_failed", error=str(exc))
        return []


def recipients_for_job(job: dict) -> list[str]:
    sender_id = str(job.get("sender_id") or "")
    seen: set[str] = set()
    recipients: list[str] = []
    for raw in job.get("user_ids") or []:
        uid = str(raw).strip()
        if not uid or uid == sender_id or uid == _DELETED or uid in seen:
            continue
        seen.add(uid)
        recipients.append(uid)
    return recipients


async def deliver_job(job: dict) -> list[str]:
    kind = str(job.get("kind") or "message")
    room_id = str(job.get("room_id") or "")
    sender_id = str(job.get("sender_id") or "")
    user_ids = recipients_for_job(job)
    delivered: list[str] = []
    if not room_id or not user_ids:
        return delivered
    title = "Ilaunching"
    body = "Room invite" if kind == "invite" else "New message"
    for row in await tokens_for_users(user_ids):
        result = await send_push(
            token=row["token"],
            environment=row.get("environment") or "production",
            title=title,
            body=body,
            room_id=room_id,
            kind=kind,
            sender_id=sender_id,
            collapse_id=f"{kind}:{room_id}",
        )
        delivered.append(row["token"])
        if result == "unregistered":
            await delete_token_value(row["token"])
    return delivered


async def publish_invite_push(*, user_ids: list[str], room_id: str, sender_id: str) -> None:
    await deliver_job(
        {
            "kind": "invite",
            "room_id": room_id,
            "sender_id": sender_id,
            "user_ids": user_ids,
        }
    )


async def _queue_client():
    import redis.asyncio as redis

    client = redis.from_url(
        REDIS_URL,
        encoding="utf-8",
        decode_responses=True,
        socket_connect_timeout=5,
        socket_timeout=None,
    )
    await client.ping()
    return client


async def push_job_loop() -> None:
    """Consume mesh push jobs from Redis. Restarts if Redis drops."""
    import asyncio

    while True:
        client = None
        try:
            client = await _queue_client()
            logger.info("push_job_loop_ready", key=PUSH_JOBS_KEY)
            while True:
                item = await client.blpop(PUSH_JOBS_KEY, timeout=5)
                if not item:
                    continue
                raw = item[1] if isinstance(item, (list, tuple)) else item
                try:
                    job = json.loads(raw)
                except (TypeError, json.JSONDecodeError):
                    continue
                try:
                    await deliver_job(job)
                except Exception as exc:
                    logger.warning("push_job_failed", error=str(exc))
        except asyncio.CancelledError:
            if client is not None:
                await client.close()
            raise
        except Exception as exc:
            logger.warning("push_job_loop_dropped", error=str(exc))
            if client is not None:
                try:
                    await client.close()
                except Exception:
                    pass
            await asyncio.sleep(2)
