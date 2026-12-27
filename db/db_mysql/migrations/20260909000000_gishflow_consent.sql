-- +goose Up
-- GishFlow thesis extension: recipient consent gate (MySQL twin).

CREATE TABLE IF NOT EXISTS `recipient_consents` (
    `id` int(10) unsigned NOT NULL AUTO_INCREMENT,
    `user_id` int(10) unsigned NOT NULL,
    `email` varchar(255) NOT NULL DEFAULT '',
    `level` varchar(32) NOT NULL DEFAULT 'standard',
    `granted_by` varchar(255) NOT NULL DEFAULT '',
    `granted_at` datetime DEFAULT NULL,
    `expires_at` datetime DEFAULT NULL,
    `note` varchar(512) DEFAULT '',
    PRIMARY KEY (`id`),
    UNIQUE KEY `idx_recipient_consents_owner_email` (`user_id`, `email`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- +goose Down
DROP TABLE IF EXISTS `recipient_consents`;
