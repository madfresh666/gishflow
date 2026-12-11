
-- +goose Up
-- SQL in section 'Up' is executed when this migration is applied
-- GishFlow thesis contribution: multi-step attack-chain state machine.
-- See the SQLite copy of this migration for the design notes; the MySQL
-- version uses JSON text (not the native JSON type) so sqlite and mysql
-- migrations stay in lock-step.

ALTER TABLE campaigns ADD COLUMN chain_id varchar(255) NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS chain_states (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    campaign_id BIGINT,
    result_id BIGINT,
    chain_id VARCHAR(255),
    current_step VARCHAR(255) NOT NULL DEFAULT '',
    steps_reached TEXT,
    started_at DATETIME,
    updated_at DATETIME,
    INDEX idx_chain_states_campaign (campaign_id),
    UNIQUE INDEX idx_chain_states_result (result_id)
) CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;

-- +goose Down
-- SQL section 'Down' is executed when this migration is rolled back
DROP TABLE IF EXISTS chain_states;
ALTER TABLE campaigns DROP COLUMN chain_id;
