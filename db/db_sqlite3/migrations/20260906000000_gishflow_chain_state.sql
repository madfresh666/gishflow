
-- +goose Up
-- SQL in section 'Up' is executed when this migration is applied
-- GishFlow thesis contribution: multi-step attack-chain state machine.
-- chain_states holds one row per (campaign, result) pair recording how far
-- the victim progressed along the chain. steps_reached is a JSON-encoded
-- append-only log (we keep it as TEXT because SQLite has no JSON type).
-- campaigns.chain_id is the chain-file id; empty string means "legacy
-- single-step campaign" and the existing linear funnel is used instead.

ALTER TABLE campaigns ADD COLUMN chain_id varchar(255) DEFAULT '';

CREATE TABLE IF NOT EXISTS "chain_states" (
    "id" integer primary key autoincrement,
    "campaign_id" integer,
    "result_id" integer,
    "chain_id" varchar(255),
    "current_step" varchar(255) DEFAULT '',
    "steps_reached" text DEFAULT '',
    "started_at" datetime,
    "updated_at" datetime
);

CREATE INDEX IF NOT EXISTS "idx_chain_states_campaign" ON "chain_states" ("campaign_id");
CREATE UNIQUE INDEX IF NOT EXISTS "idx_chain_states_result" ON "chain_states" ("result_id");

-- +goose Down
-- SQL section 'Down' is executed when this migration is rolled back
DROP INDEX IF EXISTS "idx_chain_states_result";
DROP INDEX IF EXISTS "idx_chain_states_campaign";
DROP TABLE IF EXISTS "chain_states";
-- SQLite before 3.35 cannot DROP COLUMN; leave campaigns.chain_id in place
-- on rollback — new rows get DEFAULT '' which the runtime treats as legacy.
