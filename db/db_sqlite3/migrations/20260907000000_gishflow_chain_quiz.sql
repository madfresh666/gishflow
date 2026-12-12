-- +goose Up
-- SQL in section 'Up' is executed when this migration is applied
-- GishFlow thesis extension (B7): per-step mini quiz on training pages.
-- quiz_answers is a JSON object keyed by step id, each entry is
-- {"choice": "<index>", "correct": "true|false"}. Kept as TEXT because
-- SQLite has no JSON type; the Go runtime encodes and decodes it.

ALTER TABLE chain_states ADD COLUMN quiz_answers text DEFAULT '';

-- +goose Down
-- SQL section 'Down' is executed when this migration is rolled back
-- SQLite before 3.35 cannot DROP COLUMN; leave the column in place on
-- rollback — existing rows carry the legacy empty default and the
-- pre-quiz runtime ignores it.
