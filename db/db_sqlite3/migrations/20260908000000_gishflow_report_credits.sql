-- +goose Up
-- SQL in section 'Up' is executed when this migration is applied
-- GishFlow thesis extension (C9): report-phish forwarding mailbox.
-- Each row credits an end-user (by their email) for forwarding a real
-- suspicious message to the organization's phish-report address. The
-- risk score subtracts a fixed amount per credit so a user who
-- reports consistently drives their susceptibility score down.

CREATE TABLE IF NOT EXISTS "report_credits" (
    "id" integer primary key autoincrement,
    "user_id" integer,                      -- GishFlow operator who owns the inbox
    "reporter_email" varchar(255) NOT NULL DEFAULT '',
    "subject" varchar(512) DEFAULT '',
    "source" varchar(64) DEFAULT '',        -- "api", "imap", "manual"
    "received_at" datetime
);

CREATE INDEX IF NOT EXISTS "idx_report_credits_user" ON "report_credits" ("user_id");
CREATE INDEX IF NOT EXISTS "idx_report_credits_email" ON "report_credits" ("reporter_email");

-- +goose Down
DROP INDEX IF EXISTS "idx_report_credits_email";
DROP INDEX IF EXISTS "idx_report_credits_user";
DROP TABLE IF EXISTS "report_credits";
