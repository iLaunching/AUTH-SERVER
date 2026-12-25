"""Refresh-token hash matching and rotation grace."""

from __future__ import annotations

import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from auth.session_tokens import (  # noqa: E402
    PREVIOUS_REFRESH_GRACE_SECS,
    hash_refresh_token,
    refresh_token_accepted,
    store_previous_refresh_hash,
)


class RefreshGraceTests(unittest.TestCase):
    def test_grace_window_is_twenty_four_hours(self) -> None:
        self.assertEqual(PREVIOUS_REFRESH_GRACE_SECS, 86_400)

    def test_current_hash_is_accepted(self) -> None:
        token = "current-refresh-token"
        accepted, used_grace = refresh_token_accepted(token, hash_refresh_token(token), {})
        self.assertTrue(accepted)
        self.assertFalse(used_grace)

    def test_previous_hash_is_accepted_inside_grace(self) -> None:
        previous = "old-refresh-token"
        current = "new-refresh-token"
        info = store_previous_refresh_hash({}, hash_refresh_token(previous))
        accepted, used_grace = refresh_token_accepted(
            previous,
            hash_refresh_token(current),
            info,
        )
        self.assertTrue(accepted)
        self.assertTrue(used_grace)

    def test_previous_hash_is_rejected_after_grace(self) -> None:
        previous = "old-refresh-token"
        current = "new-refresh-token"
        info = {
            "_prev_rt_hash": hash_refresh_token(previous),
            "_prev_rt_until": (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat(),
        }
        accepted, used_grace = refresh_token_accepted(
            previous,
            hash_refresh_token(current),
            info,
        )
        self.assertFalse(accepted)
        self.assertFalse(used_grace)

    def test_unknown_token_is_rejected(self) -> None:
        accepted, used_grace = refresh_token_accepted(
            "stolen",
            hash_refresh_token("current-refresh-token"),
            {},
        )
        self.assertFalse(accepted)
        self.assertFalse(used_grace)


if __name__ == "__main__":
    unittest.main()
