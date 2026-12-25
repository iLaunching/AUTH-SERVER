-- ============================================================
-- Migration: 018_push_tokens
-- Store APNs device tokens for message and invite wake-ups.
-- ============================================================

CREATE TABLE IF NOT EXISTS push_tokens (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id TEXT NOT NULL,
    token TEXT NOT NULL,
    platform TEXT NOT NULL DEFAULT 'ios',
    environment TEXT NOT NULL DEFAULT 'production',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_push_tokens_token
    ON push_tokens (token);

CREATE UNIQUE INDEX IF NOT EXISTS idx_push_tokens_user_device
    ON push_tokens (user_id, device_id);

CREATE INDEX IF NOT EXISTS idx_push_tokens_user_id
    ON push_tokens (user_id);
