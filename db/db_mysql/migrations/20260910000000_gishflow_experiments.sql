-- +goose Up
-- GishFlow thesis extension: A/B experimentation framework (MySQL twin).

CREATE TABLE IF NOT EXISTS `experiments` (
    `id` int(10) unsigned NOT NULL AUTO_INCREMENT,
    `user_id` int(10) unsigned NOT NULL,
    `name` varchar(255) NOT NULL DEFAULT '',
    `hypothesis` varchar(1024) DEFAULT '',
    `variant_a_chain_id` varchar(128) NOT NULL DEFAULT '',
    `variant_b_chain_id` varchar(128) NOT NULL DEFAULT '',
    `status` varchar(32) NOT NULL DEFAULT 'active',
    `created_at` datetime DEFAULT NULL,
    `concluded_at` datetime DEFAULT NULL,
    PRIMARY KEY (`id`),
    KEY `idx_experiments_user` (`user_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- +goose Down
DROP TABLE IF EXISTS `experiments`;
