"""Room membership ACL + pending invites (Phase 7b).

Writes Redis keys consumed by sma-router:
  sma:acl:members:{room_id}  — SET of user UUID strings

Pending invites (server-assisted discovery until account-stream fan-out is complete):
  sma:room:invites:{user_id} — HASH field room_id → JSON payload
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

import structlog
from fastapi import HTTPException, status

from config.database import get_redis

logger = structlog.get_logger()

INVITE_TTL_SECS = 86_400 * 30  # 30 days
_DELETED_ACL_SENTINEL = "__deleted__"

# Create the member set when the room is new. Otherwise require the caller to
# already belong, then add people without removing anyone who is already a member.
_REGISTER_ACL_LUA = """
local acl = KEYS[1]
local caller = ARGV[1]
if redis.call('EXISTS', acl) == 1 then
  if redis.call('SISMEMBER', acl, caller) == 0 then
    return {err = 'NOT_A_MEMBER'}
  end
else
  redis.call('SADD', acl, caller)
end
for i = 2, #ARGV do
  if ARGV[i] ~= '' then
    redis.call('SADD', acl, ARGV[i])
  end
end
return redis.call('SMEMBERS', acl)
"""


def _acl_key(room_id: str) -> str:
    return f"sma:acl:members:{room_id}"


def _invites_key(user_id: str) -> str:
    return f"sma:room:invites:{user_id}"


def _parse_uuid(value: str, label: str) -> str:
    try:
        return str(UUID(value.strip()))
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"error": f"Invalid {label}.", "code": "INVALID_UUID"},
        ) from exc


def _roster_entry(user_id: str, display_name: str = "", role: str = "member") -> dict[str, str]:
    return {
        "user_id": user_id,
        "display_name": display_name.strip(),
        "role": (role or "member").strip() or "member",
    }


async def register_room_membership(
    *,
    room_id: str,
    creator_user_id: str,
    member_user_ids: list[str],
    room_name: str,
    room_key_b64: str,
    member_can_send_messages: bool = True,
    member_can_add_members: bool = False,
    room_context: str = "MultiParty",
    invited_by_display_name: str = "",
    invited_by_poster_config: str | None = None,
    invited_by_poster_text_values: str | None = None,
    members_roster: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Add members to the room ACL and enqueue invites. Existing members stay."""
    room_id = _parse_uuid(room_id, "room_id")
    creator_user_id = _parse_uuid(creator_user_id, "creator_user_id")
    requested = []
    seen_requested: set[str] = set()
    for raw in member_user_ids:
        user_id = _parse_uuid(raw, "member_user_id")
        if user_id in seen_requested:
            continue
        seen_requested.add(user_id)
        requested.append(user_id)

    if not room_key_b64 or not room_key_b64.strip():
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"error": "room_key_b64 is required.", "code": "MISSING_ROOM_KEY"},
        )

    client = await get_redis()
    if not client:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"error": "Redis unavailable.", "code": "REDIS_UNAVAILABLE"},
        )

    acl = _acl_key(room_id)
    try:
        raw_members = await client.eval(_REGISTER_ACL_LUA, 1, acl, creator_user_id, *requested)
    except Exception as exc:
        message = str(exc)
        if "NOT_A_MEMBER" in message:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "error": "Only a room member can update this room.",
                    "code": "NOT_A_MEMBER",
                },
            ) from exc
        raise

    members = {
        str(uid)
        for uid in (raw_members or [])
        if str(uid) != _DELETED_ACL_SENTINEL
    }
    members.add(creator_user_id)

    invited_by_phone: str | None = None
    try:
        from services.identity import identity_service

        identity = await identity_service.get_identity(creator_user_id)
        if identity and identity.get("real_phone"):
            invited_by_phone = str(identity["real_phone"])
    except Exception:
        invited_by_phone = None

    display = (invited_by_display_name or "").strip()
    context = (room_context or "MultiParty").strip() or "MultiParty"
    poster_config = (invited_by_poster_config or "").strip() or None
    poster_text = (invited_by_poster_text_values or "").strip() or None
    if poster_text in ("", "{}"):
        poster_text = None

    roster_by_id: dict[str, dict[str, str]] = {}
    for raw in members_roster or []:
        user_id = str(raw.get("user_id") or "").strip()
        try:
            user_id = _parse_uuid(user_id, "member_user_id")
        except HTTPException:
            continue
        roster_by_id[user_id] = _roster_entry(
            user_id,
            str(raw.get("display_name") or ""),
            str(raw.get("role") or "member"),
        )
    for user_id in sorted(members):
        roster_by_id.setdefault(
            user_id,
            _roster_entry(
                user_id,
                display if user_id == creator_user_id else "",
                "owner" if user_id == creator_user_id else "member",
            ),
        )
    roster = [roster_by_id[user_id] for user_id in sorted(roster_by_id)]

    now = datetime.now(timezone.utc).isoformat()
    invite_payload: dict[str, Any] = {
        "room_id": room_id,
        "room_name": room_name or "Room",
        "room_key_b64": room_key_b64.strip(),
        "invited_by": creator_user_id,
        "invited_by_display_name": display,
        "invited_by_phone": invited_by_phone,
        "room_context": context,
        "member_can_send_messages": member_can_send_messages,
        "member_can_add_members": member_can_add_members,
        "created_at": now,
        "members": roster,
    }
    if poster_config:
        invite_payload["invited_by_poster_config"] = poster_config
    if poster_text:
        invite_payload["invited_by_poster_text_values"] = poster_text
    body = json.dumps(invite_payload)

    invited: list[str] = []
    for uid in requested:
        if uid == creator_user_id:
            continue
        key = _invites_key(uid)
        await client.hset(key, room_id, body)
        await client.expire(key, INVITE_TTL_SECS)
        invited.append(uid)

    if invited:
        try:
            from services.push_delivery import publish_invite_push

            await publish_invite_push(
                user_ids=invited,
                room_id=room_id,
                sender_id=creator_user_id,
            )
        except Exception as exc:
            logger.warning("invite push skipped", room_id=room_id, error=str(exc))

    logger.info(
        "room membership registered",
        room_id=room_id,
        member_count=len(members),
        invited_count=len(invited),
    )
    return {
        "room_id": room_id,
        "member_user_ids": sorted(members),
        "invited_user_ids": invited,
    }


async def list_pending_invites(user_id: str) -> list[dict[str, Any]]:
    user_id = _parse_uuid(user_id, "user_id")
    client = await get_redis()
    if not client:
        return []
    raw = await client.hgetall(_invites_key(user_id))
    out: list[dict[str, Any]] = []
    for _room_id, payload in (raw or {}).items():
        try:
            out.append(json.loads(payload))
        except (TypeError, json.JSONDecodeError):
            continue
    return out


async def leave_room(user_id: str, room_id: str) -> dict[str, Any]:
    """Remove this user from the room ACL and clear their pending invite.

    An empty member set is replaced with a tombstone so the mesh ACL key stays
    present. A missing ACL key is treated as open by sma-router.
    """
    user_id = _parse_uuid(user_id, "user_id")
    room_id = _parse_uuid(room_id, "room_id")
    client = await get_redis()
    if not client:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"error": "Redis unavailable.", "code": "REDIS_UNAVAILABLE"},
        )

    acl = _acl_key(room_id)
    await client.srem(acl, user_id)
    remaining = await client.smembers(acl)
    live_members = {str(uid) for uid in (remaining or []) if str(uid) != _DELETED_ACL_SENTINEL}
    if not live_members:
        await client.delete(acl)
        await client.sadd(acl, _DELETED_ACL_SENTINEL)

    await client.hdel(_invites_key(user_id), room_id)
    logger.info("room member left", room_id=room_id, user_id=user_id, remaining=len(live_members))
    return {
        "room_id": room_id,
        "member_user_ids": sorted(live_members),
    }


async def ack_invite(user_id: str, room_id: str) -> None:
    user_id = _parse_uuid(user_id, "user_id")
    room_id = _parse_uuid(room_id, "room_id")
    client = await get_redis()
    if not client:
        return
    await client.hdel(_invites_key(user_id), room_id)


async def is_member(room_id: str, user_id: str) -> bool:
    room_id = _parse_uuid(room_id, "room_id")
    user_id = _parse_uuid(user_id, "user_id")
    client = await get_redis()
    if not client:
        return False
    return bool(await client.sismember(_acl_key(room_id), user_id))
