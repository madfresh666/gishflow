-- +goose Up
-- GishFlow thesis extension: A/B experimentation framework.
-- An Experiment pairs two chain ids; recipients are assigned to one
-- variant deterministically by a hash of (experiment_id, email) so
-- re-running the assignment on a different day yields the same
-- allocation. Results are computed from the Results table at query
-- time — nothing is denormalized into this row — so the schema
-- stays tiny and the statistics stay reproducible from the raw
-- events.

CREATE TABLE IF NOT EXISTS "experiments" (
    "id" integer primary key autoincrement,
    "user_id" integer NOT NULL,
    "name" varchar(255) NOT NULL DEFAULT '',
    "hypothesis" varchar(1024) DEFAULT '',
    "variant_a_chain_id" varchar(128) NOT NULL DEFAULT '',
    "variant_b_chain_id" varchar(128) NOT NULL DEFAULT '',
    "status" varchar(32) NOT NULL DEFAULT 'active',  -- active | concluded
    "created_at" datetime,
    "concluded_at" datetime
);

CREATE INDEX IF NOT EXISTS "idx_experiments_user" ON "experiments" ("user_id");

-- +goose Down
DROP INDEX IF EXISTS "idx_experiments_user";
DROP TABLE IF EXISTS "experiments";
