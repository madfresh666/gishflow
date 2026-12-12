-- +goose Up
-- See sqlite3 copy for design notes.

CREATE TABLE IF NOT EXISTS report_credits (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT,
    reporter_email VARCHAR(255) NOT NULL DEFAULT '',
    subject VARCHAR(512),
    source VARCHAR(64),
    received_at DATETIME,
    INDEX idx_report_credits_user (user_id),
    INDEX idx_report_credits_email (reporter_email)
) CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;

-- +goose Down
DROP TABLE IF EXISTS report_credits;
