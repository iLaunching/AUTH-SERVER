"""Apply additive identity schema changes at startup."""

from __future__ import annotations

from pathlib import Path

import structlog
from sqlalchemy import text

from config.database import engine

logger = structlog.get_logger()

_MIGRATION = Path(__file__).resolve().parents[2] / "migrations" / "017_sms_delivery_receipts.sql"


def _statements(sql: str) -> list[str]:
    """Split SQL while keeping dollar-quoted blocks intact."""
    statements: list[str] = []
    current: list[str] = []
    in_dollar = False
    for line in sql.splitlines():
        stripped = line.strip()
        if not in_dollar and stripped.startswith("--"):
            continue
        if "$$" in line:
            if line.count("$$") % 2 == 1:
                in_dollar = not in_dollar
        current.append(line)
        if not in_dollar and stripped.endswith(";"):
            statement = "\n".join(current).strip()
            if statement:
                statements.append(statement)
            current = []
    tail = "\n".join(current).strip()
    if tail:
        statements.append(tail)
    return statements


async def ensure_identity_schema() -> None:
    if engine is None or not _MIGRATION.exists():
        return
    sql = _MIGRATION.read_text(encoding="utf-8")
    try:
        async with engine.begin() as conn:
            exists = await conn.execute(
                text("SELECT to_regclass('public.phone_verification_attempts') IS NOT NULL")
            )
            if not exists.scalar():
                logger.warning("identity_schema_skipped", reason="phone_verification_attempts missing")
                return
            for statement in _statements(sql):
                await conn.execute(text(statement))
        logger.info("identity_schema_ready", migration=_MIGRATION.name)
    except Exception as exc:
        logger.error("identity_schema_failed", error=str(exc), migration=_MIGRATION.name)
