"""Membership rules for room ACL registration."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services import room_membership  # noqa: E402


CREATOR = "11111111-1111-1111-1111-111111111111"
PEER = "22222222-2222-2222-2222-222222222222"
OTHER = "33333333-3333-3333-3333-333333333333"
STRANGER = "44444444-4444-4444-4444-444444444444"
ROOM = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"


class FakeRedis:
    def __init__(self) -> None:
        self.sets: dict[str, set[str]] = {}
        self.hashes: dict[str, dict[str, str]] = {}

    async def eval(self, _script: str, _numkeys: int, acl: str, caller: str, *requested: str):
        members = self.sets.get(acl)
        if members is not None and caller not in members:
            raise RuntimeError("NOT_A_MEMBER")
        members = self.sets.setdefault(acl, set())
        members.add(caller)
        for user_id in requested:
            if user_id:
                members.add(user_id)
        return list(members)

    async def hset(self, key: str, field: str, value: str) -> None:
        self.hashes.setdefault(key, {})[field] = value

    async def expire(self, _key: str, _ttl: int) -> None:
        return None

    async def hgetall(self, key: str) -> dict[str, str]:
        return dict(self.hashes.get(key, {}))

    async def sismember(self, key: str, value: str) -> bool:
        return value in self.sets.get(key, set())

    async def srem(self, key: str, value: str) -> None:
        self.sets.get(key, set()).discard(value)

    async def smembers(self, key: str) -> set[str]:
        return set(self.sets.get(key, set()))

    async def delete(self, key: str) -> None:
        self.sets.pop(key, None)
        self.hashes.pop(key, None)

    async def sadd(self, key: str, *values: str) -> None:
        self.sets.setdefault(key, set()).update(values)

    async def hdel(self, key: str, field: str) -> None:
        self.hashes.get(key, {}).pop(field, None)


class RoomMembershipTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.redis = FakeRedis()
        self.redis_patch = patch("services.room_membership.get_redis", AsyncMock(return_value=self.redis))
        self.redis_patch.start()

    async def asyncTearDown(self) -> None:
        self.redis_patch.stop()

    async def _register(self, caller: str, member_ids: list[str], roster: list[dict[str, str]] | None = None):
        return await room_membership.register_room_membership(
            room_id=ROOM,
            creator_user_id=caller,
            member_user_ids=member_ids,
            room_name="Weekend",
            room_key_b64="cm9vbS1rZXk=",
            room_context="MultiParty",
            invited_by_display_name="Alex",
            members_roster=roster,
        )

    async def test_first_register_creates_creator_membership(self) -> None:
        result = await self._register(CREATOR, [])
        self.assertEqual(result["member_user_ids"], [CREATOR])
        self.assertEqual(result["invited_user_ids"], [])
        self.assertTrue(await room_membership.is_member(ROOM, CREATOR))

    async def test_creator_only_register_keeps_invited_members(self) -> None:
        await self._register(CREATOR, [])
        await self._register(
            CREATOR,
            [PEER, OTHER],
            roster=[
                {"user_id": CREATOR, "display_name": "Alex", "role": "owner"},
                {"user_id": PEER, "display_name": "Sam", "role": "member"},
                {"user_id": OTHER, "display_name": "Riley", "role": "member"},
            ],
        )
        result = await self._register(CREATOR, [])
        self.assertEqual(result["member_user_ids"], sorted([CREATOR, PEER, OTHER]))
        self.assertTrue(await room_membership.is_member(ROOM, PEER))
        self.assertTrue(await room_membership.is_member(ROOM, OTHER))

    async def test_non_member_cannot_change_membership(self) -> None:
        await self._register(CREATOR, [PEER])
        with self.assertRaises(HTTPException) as raised:
            await self._register(STRANGER, [STRANGER])
        self.assertEqual(raised.exception.status_code, 403)
        self.assertFalse(await room_membership.is_member(ROOM, STRANGER))
        self.assertTrue(await room_membership.is_member(ROOM, PEER))

    async def test_invite_carries_room_context_and_full_roster(self) -> None:
        await self._register(CREATOR, [])
        await self._register(
            CREATOR,
            [PEER, OTHER],
            roster=[
                {"user_id": CREATOR, "display_name": "Alex", "role": "owner"},
                {"user_id": PEER, "display_name": "Sam", "role": "member"},
                {"user_id": OTHER, "display_name": "Riley", "role": "member"},
            ],
        )
        invites = await room_membership.list_pending_invites(PEER)
        self.assertEqual(len(invites), 1)
        invite = invites[0]
        self.assertEqual(invite["room_context"], "MultiParty")
        self.assertEqual(invite["room_key_b64"], "cm9vbS1rZXk=")
        roster_ids = {member["user_id"] for member in invite["members"]}
        self.assertEqual(roster_ids, {CREATOR, PEER, OTHER})
        stored = json.loads(self.redis.hashes[f"sma:room:invites:{PEER}"][ROOM])
        self.assertEqual(stored["members"], invite["members"])

    async def test_leave_removes_member_and_keeps_the_others(self) -> None:
        await self._register(CREATOR, [])
        await self._register(CREATOR, [PEER, OTHER])
        result = await room_membership.leave_room(PEER, ROOM)
        self.assertEqual(result["member_user_ids"], sorted([CREATOR, OTHER]))
        self.assertFalse(await room_membership.is_member(ROOM, PEER))
        self.assertTrue(await room_membership.is_member(ROOM, CREATOR))
        self.assertTrue(await room_membership.is_member(ROOM, OTHER))
        self.assertEqual(await room_membership.list_pending_invites(PEER), [])

    async def test_last_member_leave_keeps_acl_closed(self) -> None:
        await self._register(CREATOR, [])
        result = await room_membership.leave_room(CREATOR, ROOM)
        self.assertEqual(result["member_user_ids"], [])
        self.assertFalse(await room_membership.is_member(ROOM, CREATOR))
        self.assertIn(ROOM, "".join(self.redis.sets.keys()))
        acl = self.redis.sets[f"sma:acl:members:{ROOM}"]
        self.assertEqual(acl, {"__deleted__"})
        with self.assertRaises(HTTPException) as raised:
            await self._register(STRANGER, [STRANGER])
        self.assertEqual(raised.exception.status_code, 403)


if __name__ == "__main__":
    unittest.main()
