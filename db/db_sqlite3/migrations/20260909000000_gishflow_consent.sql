-- +goose Up
-- GishFlow thesis extension: recipient consent gate.
-- Records the informed-consent level each recipient (identified by
-- email within an operator's org) has granted for GishFlow to run
-- against them. The Adaptive Difficulty Engine reads this table
-- before selecting a chain; a recipient without a stored row is
-- treated as consent level "standard" to stay backwards compatible
-- with existing fleets. Only chains the policy marks as "hard" are
-- gated; "easy" and "medium" are always allowed under standard
-- consent so the training programme keeps running.

CREATE TABLE IF NOT EXISTS "recipient_consents" (
    "id" integer primary key autoincrement,
    "user_id" integer NOT NULL,                         -- GishFlow operator
    "email" varchar(255) NOT NULL DEFAULT '',           -- recipient identity
    "level" varchar(32) NOT NULL DEFAULT 'standard',    -- "none" | "standard" | "high_risk"
    "granted_by" varchar(255) NOT NULL DEFAULT '',      -- operator username recorded for audit
    "granted_at" datetime,
    "expires_at" datetime,                              -- nullable; empty = no expiry
    "note" varchar(512) DEFAULT ''                      -- free-text for the audit trail
);

CREATE UNIQUE INDEX IF NOT EXISTS "idx_recipient_consents_owner_email"
    ON "recipient_consents" ("user_id", "email");

-- +goose Down
DROP INDEX IF EXISTS "idx_recipient_consents_owner_email";
DROP TABLE IF EXISTS "recipient_consents";
