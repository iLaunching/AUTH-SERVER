-- ============================================================
-- Migration: 017_sms_delivery_receipts
-- Record provider message IDs and delivery receipts for SMS OTP attempts.
-- Allow a phone number to be reused after its identity is revoked or its
-- owning account no longer exists.
-- ============================================================

ALTER TABLE phone_verification_attempts
    ADD COLUMN IF NOT EXISTS provider TEXT,
    ADD COLUMN IF NOT EXISTS provider_message_id TEXT,
    ADD COLUMN IF NOT EXISTS delivery_status TEXT,
    ADD COLUMN IF NOT EXISTS delivery_error TEXT,
    ADD COLUMN IF NOT EXISTS delivery_updated_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS delivery_occurred_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_pva_provider_message_id
    ON phone_verification_attempts (provider, provider_message_id)
    WHERE provider_message_id IS NOT NULL;

-- Webhook events are stored so a receipt that arrives before the send
-- response has saved the provider message ID can still be applied.
CREATE TABLE IF NOT EXISTS sms_delivery_events (
    id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    provider             TEXT NOT NULL,
    event_id             TEXT NOT NULL,
    provider_message_id  TEXT NOT NULL,
    event_type           TEXT NOT NULL,
    delivery_status      TEXT,
    delivery_error       TEXT,
    occurred_at          TIMESTAMPTZ,
    received_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (provider, event_id)
);

CREATE INDEX IF NOT EXISTS idx_sms_delivery_events_message
    ON sms_delivery_events (provider, provider_message_id, occurred_at DESC);

-- Revoked identities must not keep a phone number or user reserved.
DO $$
DECLARE
    constraint_name TEXT;
BEGIN
    FOR constraint_name IN
        SELECT c.conname
        FROM pg_constraint c
        JOIN pg_class t ON t.oid = c.conrelid
        JOIN pg_namespace n ON n.oid = t.relnamespace
        WHERE n.nspname = 'public'
          AND t.relname = 'phone_identities'
          AND c.contype = 'u'
          AND pg_get_constraintdef(c.oid) IN (
              'UNIQUE (user_id)',
              'UNIQUE (real_phone)',
              'UNIQUE (real_phone_hash)'
          )
    LOOP
        EXECUTE format('ALTER TABLE phone_identities DROP CONSTRAINT %I', constraint_name);
    END LOOP;
END $$;

CREATE UNIQUE INDEX IF NOT EXISTS uq_phone_identities_active_user
    ON phone_identities (user_id)
    WHERE revoked_at IS NULL;

CREATE UNIQUE INDEX IF NOT EXISTS uq_phone_identities_active_phone
    ON phone_identities (real_phone)
    WHERE revoked_at IS NULL;

CREATE UNIQUE INDEX IF NOT EXISTS uq_phone_identities_active_phone_hash
    ON phone_identities (real_phone_hash)
    WHERE revoked_at IS NULL;
