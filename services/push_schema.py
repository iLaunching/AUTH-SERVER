"""Apply additive push-token schema changes at startup."""

from __future__ import annotations

from pathlib import Path

import structlog
from sqlalchemy import text

from config.database import engine
from services.identity.schema import _statements

logger = structlog.get_logger()

_MIGRATION = Path(__file__).resolve().parents[1] / "migrations" / "018_push_tokens.sql"


async def ensure_push_schema() -> None:
    if engine is None or not _MIGRATION.exists():
        return
    sql = _MIGRATION.read_text(encoding="utf-8")
    try:
        async with engine.begin() as conn:
            exists = await conn.execute(text("SELECT to_regclass('public.users') IS NOT NULL"))
            if not exists.scalar():
                logger.warning("push_schema_skipped", reason="users table missing")
                return
            for statement in _statements(sql):
                await conn.execute(text(statement))
        logger.info("push_schema_ready", migration=_MIGRATION.name)
    except Exception as exc:
        logger.error("push_schema_failed", error=str(exc), migration=_MIGRATION.name)
