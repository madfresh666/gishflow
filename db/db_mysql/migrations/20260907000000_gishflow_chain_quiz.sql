-- +goose Up
-- SQL in section 'Up' is executed when this migration is applied
-- GishFlow thesis extension (B7): per-step mini quiz on training pages.
-- quiz_answers is a JSON-encoded map keyed by step id. See the sqlite3
-- copy of this migration for the shape of each entry.

ALTER TABLE chain_states ADD COLUMN quiz_answers TEXT;

-- +goose Down
-- SQL section 'Down' is executed when this migration is rolled back
ALTER TABLE chain_states DROP COLUMN quiz_answers;
