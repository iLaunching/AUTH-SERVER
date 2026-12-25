"""APNs token registration, deletion, and push-job fan-out."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services import apns, push_delivery  # noqa: E402


USER_ID = "11111111-1111-1111-1111-111111111111"
PEER_ID = "22222222-2222-2222-2222-222222222222"
SENDER_ID = "33333333-3333-3333-3333-333333333333"
ROOM_ID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"


class FakeRow:
    def __init__(self, mapping: dict[str, str]) -> None:
        self._mapping = mapping


class FakeSession:
    def __init__(self, store: list[dict[str, str]]) -> None:
        self.store = store

    async def execute(self, statement, params=None):
        sql = str(statement)
        params = params or {}
        if "DELETE FROM push_tokens" in sql:
            token = params.get("token")
            user_id = params.get("user_id")
            device_id = params.get("device_id")
            kept = []
            for row in self.store:
                drop = False
                if token and row["token"] == token and (user_id is None or row["user_id"] == user_id):
                    drop = True
                if user_id and device_id and row["user_id"] == user_id and row["device_id"] == device_id:
                    drop = True
                if not drop:
                    kept.append(row)
            self.store[:] = kept
            return []
        if "INSERT INTO push_tokens" in sql:
            self.store.append(
                {
                    "user_id": params["user_id"],
                    "device_id": params["device_id"],
                    "token": params["token"],
                    "environment": params["environment"],
                    "platform": params["platform"],
                }
            )
            return []
        if "FROM push_tokens" in sql:
            wanted = {value for key, value in params.items() if key.startswith("id")}
            return [FakeRow(row) for row in self.store if row["user_id"] in wanted]
        return []

    async def commit(self) -> None:
        return None

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_exc) -> bool:
        return False


class PushDeliveryTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.store: list[dict[str, str]] = []
        self.session_patch = patch.object(
            push_delivery,
            "async_session_maker",
            lambda: FakeSession(self.store),
        )
        self.session_patch.start()

    async def asyncTearDown(self) -> None:
        self.session_patch.stop()

    def test_job_fan_out_skips_sender_and_deleted(self) -> None:
        recipients = push_delivery.recipients_for_job(
            {
                "sender_id": SENDER_ID,
                "user_ids": [SENDER_ID, PEER_ID, "__deleted__", PEER_ID, USER_ID],
            }
        )
        self.assertEqual(recipients, [PEER_ID, USER_ID])

    async def test_register_and_delete_push_token(self) -> None:
        await push_delivery.upsert_push_token(
            user_id=USER_ID,
            device_id="device-1",
            token="apns-token",
            platform="ios",
            environment="sandbox",
        )
        self.assertEqual(len(self.store), 1)
        self.assertEqual(self.store[0]["token"], "apns-token")

        await push_delivery.upsert_push_token(
            user_id=USER_ID,
            device_id="device-1",
            token="apns-token-rotated",
            platform="ios",
            environment="sandbox",
        )
        self.assertEqual(len(self.store), 1)
        self.assertEqual(self.store[0]["token"], "apns-token-rotated")

        rows = await push_delivery.tokens_for_users([USER_ID])
        self.assertEqual(rows[0]["token"], "apns-token-rotated")

        await push_delivery.delete_push_token(user_id=USER_ID, token="apns-token-rotated")
        self.assertEqual(self.store, [])

    async def test_deliver_job_sends_to_member_tokens(self) -> None:
        await push_delivery.upsert_push_token(
            user_id=PEER_ID,
            device_id="phone-b",
            token="peer-token",
            platform="ios",
            environment="sandbox",
        )
        with patch.object(push_delivery, "send_push", AsyncMock(return_value="ok")) as send_push:
            delivered = await push_delivery.deliver_job(
                {
                    "kind": "message",
                    "room_id": ROOM_ID,
                    "sender_id": SENDER_ID,
                    "user_ids": [SENDER_ID, PEER_ID],
                }
            )
        self.assertEqual(delivered, ["peer-token"])
        send_push.assert_awaited_once()
        kwargs = send_push.await_args.kwargs
        self.assertEqual(kwargs["token"], "peer-token")
        self.assertEqual(kwargs["room_id"], ROOM_ID)
        self.assertEqual(kwargs["kind"], "message")
        self.assertEqual(kwargs["sender_id"], SENDER_ID)
        self.assertEqual(kwargs["body"], "New message")

    async def test_missing_apns_credentials_skip_send(self) -> None:
        with patch.object(apns, "apns_configured", return_value=False):
            result = await apns.send_push(
                token="abc",
                environment="sandbox",
                title="Ilaunching",
                body="New message",
                room_id=ROOM_ID,
                kind="message",
                sender_id=SENDER_ID,
            )
        self.assertEqual(result, "skipped")

    async def test_unregistered_token_is_dropped(self) -> None:
        await push_delivery.upsert_push_token(
            user_id=PEER_ID,
            device_id="phone-b",
            token="stale-token",
            platform="ios",
            environment="production",
        )
        with patch.object(push_delivery, "send_push", AsyncMock(return_value="unregistered")):
            await push_delivery.deliver_job(
                {
                    "kind": "invite",
                    "room_id": ROOM_ID,
                    "sender_id": SENDER_ID,
                    "user_ids": [PEER_ID],
                }
            )
        self.assertEqual(self.store, [])


if __name__ == "__main__":
    unittest.main()
