-- ============================================================================
-- FraudGuard Migration 002: Intelligent Fraud Detection Centre & Threat Intel
-- Target: MySQL 8.0+ / MariaDB 10.5+
-- Safe & incremental: preserves all existing tables and data.
-- ============================================================================

CREATE TABLE IF NOT EXISTS `detection_history` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `scan_ref` VARCHAR(32) NOT NULL UNIQUE,
    `user_id` INT NULL,
    `detection_type` VARCHAR(32) NOT NULL COMMENT 'email_auto, email_manual, qr, url, phone, upi, image',
    `input_summary` VARCHAR(512) NOT NULL,
    `input_hash` VARCHAR(64) NOT NULL,
    `risk_score` INT NOT NULL DEFAULT 0,
    `risk_level` VARCHAR(32) NOT NULL DEFAULT 'Low' COMMENT 'Low, Medium, High, Critical, Inconclusive',
    `classification` VARCHAR(64) NOT NULL DEFAULT 'inconclusive',
    `status` VARCHAR(32) NOT NULL DEFAULT 'completed',
    `external_status` VARCHAR(128) NULL,
    `summary_text` TEXT NULL,
    `recommended_action` TEXT NULL,
    `raw_result_json` LONGTEXT NULL,
    `linked_incident_ref` VARCHAR(32) NULL,
    `ip_address` VARCHAR(45) NULL,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX `idx_dh_user` (`user_id`),
    INDEX `idx_dh_type` (`detection_type`),
    INDEX `idx_dh_risk` (`risk_level`),
    INDEX `idx_dh_hash` (`input_hash`),
    INDEX `idx_dh_created` (`created_at`),
    CONSTRAINT `fk_dh_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `detection_evidence` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `detection_id` INT NOT NULL,
    `category` VARCHAR(64) NOT NULL,
    `severity` VARCHAR(32) NOT NULL DEFAULT 'Info',
    `indicator` VARCHAR(255) NULL,
    `title` VARCHAR(255) NOT NULL,
    `detail` TEXT NOT NULL,
    `weight` INT NOT NULL DEFAULT 0,
    `source` VARCHAR(64) NOT NULL DEFAULT 'local_engine',
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX `idx_de_detection` (`detection_id`),
    INDEX `idx_de_source` (`source`),
    CONSTRAINT `fk_de_detection` FOREIGN KEY (`detection_id`) REFERENCES `detection_history` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `fraud_indicators` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `indicator_type` VARCHAR(32) NOT NULL COMMENT 'phone, upi, url, email_domain, email_address',
    `indicator_value` VARCHAR(512) NOT NULL,
    `normalized_value` VARCHAR(255) NOT NULL,
    `total_reports` INT NOT NULL DEFAULT 0,
    `verified_reports` INT NOT NULL DEFAULT 0,
    `pending_reports` INT NOT NULL DEFAULT 0,
    `disputed_reports` INT NOT NULL DEFAULT 0,
    `verification_status` VARCHAR(32) NOT NULL DEFAULT 'pending' COMMENT 'unverified, pending, verified, disputed, safe',
    `primary_category` VARCHAR(64) NULL,
    `risk_notes` TEXT NULL,
    `last_reported_at` DATETIME NULL,
    `verified_by` INT NULL,
    `verified_at` DATETIME NULL,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY `uq_indicator_type_norm` (`indicator_type`, `normalized_value`),
    INDEX `idx_fi_status` (`verification_status`),
    INDEX `idx_fi_last_reported` (`last_reported_at`),
    CONSTRAINT `fk_fi_verified_by` FOREIGN KEY (`verified_by`) REFERENCES `users` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `indicator_reports` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `indicator_id` INT NOT NULL,
    `reporter_user_id` INT NULL,
    `reporter_ip` VARCHAR(45) NULL,
    `category` VARCHAR(64) NOT NULL DEFAULT 'other',
    `description` TEXT NOT NULL,
    `evidence_text` TEXT NULL,
    `status` VARCHAR(32) NOT NULL DEFAULT 'pending' COMMENT 'pending, verified, disputed',
    `reviewed_by` INT NULL,
    `reviewed_at` DATETIME NULL,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX `idx_ir_indicator` (`indicator_id`),
    INDEX `idx_ir_status` (`status`),
    CONSTRAINT `fk_ir_indicator` FOREIGN KEY (`indicator_id`) REFERENCES `fraud_indicators` (`id`) ON DELETE CASCADE,
    CONSTRAINT `fk_ir_reporter` FOREIGN KEY (`reporter_user_id`) REFERENCES `users` (`id`) ON DELETE SET NULL,
    CONSTRAINT `fk_ir_reviewer` FOREIGN KEY (`reviewed_by`) REFERENCES `users` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `email_connections` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `user_id` INT NULL,
    `provider` VARCHAR(32) NOT NULL DEFAULT 'gmail',
    `email_address` VARCHAR(160) NOT NULL,
    `encrypted_access_token` TEXT NOT NULL,
    `encrypted_refresh_token` TEXT NULL,
    `token_expires_at` INT NOT NULL DEFAULT 0,
    `scopes` TEXT NULL,
    `status` VARCHAR(32) NOT NULL DEFAULT 'connected' COMMENT 'connected, expired, revoked, disconnected, error',
    `monitoring_mode` VARCHAR(32) NOT NULL DEFAULT 'manual' COMMENT 'manual, pubsub, polling',
    `last_sync_at` DATETIME NULL,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX `idx_ec_user` (`user_id`),
    INDEX `idx_ec_email` (`email_address`),
    CONSTRAINT `fk_ec_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `email_scan_history` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `user_id` INT NULL,
    `connection_id` INT NULL,
    `detection_id` INT NULL,
    `gmail_msg_id` VARCHAR(128) NULL,
    `sender_name` VARCHAR(160) NULL,
    `sender_email` VARCHAR(190) NULL,
    `sender_domain` VARCHAR(160) NULL,
    `reply_to` VARCHAR(190) NULL,
    `subject` VARCHAR(512) NULL,
    `received_at` DATETIME NULL,
    `auth_spf` VARCHAR(32) NULL,
    `auth_dkim` VARCHAR(32) NULL,
    `auth_dmarc` VARCHAR(32) NULL,
    `has_suspicious_attachments` TINYINT(1) NOT NULL DEFAULT 0,
    `attachment_names` TEXT NULL,
    `risk_score` INT NOT NULL DEFAULT 0,
    `risk_level` VARCHAR(32) NOT NULL DEFAULT 'Low',
    `verdict` VARCHAR(32) NOT NULL DEFAULT 'SAFE',
    `extracted_urls_json` TEXT NULL,
    `findings_json` LONGTEXT NULL,
    `incident_ref` VARCHAR(32) NULL,
    `scanned_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX `idx_esh_user` (`user_id`),
    INDEX `idx_esh_msg` (`gmail_msg_id`),
    INDEX `idx_esh_risk` (`risk_level`),
    INDEX `idx_esh_scanned` (`scanned_at`),
    CONSTRAINT `fk_esh_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE SET NULL,
    CONSTRAINT `fk_esh_conn` FOREIGN KEY (`connection_id`) REFERENCES `email_connections` (`id`) ON DELETE SET NULL,
    CONSTRAINT `fk_esh_det` FOREIGN KEY (`detection_id`) REFERENCES `detection_history` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `email_monitoring_state` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `connection_id` INT NOT NULL,
    `gmail_email` VARCHAR(160) NOT NULL,
    `pubsub_topic` VARCHAR(255) NULL,
    `watch_history_id` VARCHAR(64) NULL,
    `watch_expiration` BIGINT NULL,
    `last_history_id` VARCHAR(64) NULL,
    `polling_interval_sec` INT NOT NULL DEFAULT 300,
    `is_active` TINYINT(1) NOT NULL DEFAULT 0,
    `last_poll_at` DATETIME NULL,
    `last_error` TEXT NULL,
    `retry_count` INT NOT NULL DEFAULT 0,
    `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY `uq_ems_conn` (`connection_id`),
    CONSTRAINT `fk_ems_conn` FOREIGN KEY (`connection_id`) REFERENCES `email_connections` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `notification_logs` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `user_id` INT NULL,
    `channel` VARCHAR(32) NOT NULL COMMENT 'pubsub, cron_poll, soc_alert',
    `event_type` VARCHAR(64) NOT NULL,
    `reference_id` VARCHAR(64) NULL,
    `payload_json` TEXT NULL,
    `status` VARCHAR(32) NOT NULL DEFAULT 'logged',
    `error_message` TEXT NULL,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX `idx_nl_channel` (`channel`),
    INDEX `idx_nl_created` (`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `admin_audit_logs` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `admin_user_id` INT NULL,
    `admin_name` VARCHAR(128) NOT NULL,
    `action` VARCHAR(64) NOT NULL,
    `target_type` VARCHAR(64) NOT NULL,
    `target_id` VARCHAR(64) NOT NULL,
    `old_value` TEXT NULL,
    `new_value` TEXT NULL,
    `note` TEXT NULL,
    `ip_address` VARCHAR(45) NULL,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX `idx_aal_admin` (`admin_user_id`),
    INDEX `idx_aal_action` (`action`),
    INDEX `idx_aal_created` (`created_at`),
    CONSTRAINT `fk_aal_admin` FOREIGN KEY (`admin_user_id`) REFERENCES `users` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `api_reputation_cache` (
    `cache_key` VARCHAR(128) PRIMARY KEY,
    `provider` VARCHAR(64) NOT NULL,
    `response_json` LONGTEXT NOT NULL,
    `expires_at` INT NOT NULL,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX `idx_arc_exp` (`expires_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `app_settings` (
    `setting_key` VARCHAR(128) PRIMARY KEY,
    `setting_value` TEXT NOT NULL,
    `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `gmail_oauth_tokens` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `gmail_address` VARCHAR(160) NOT NULL,
    `access_token` TEXT NOT NULL,
    `refresh_token` TEXT NULL,
    `expires_at` INT NOT NULL DEFAULT 0,
    `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `gmail_scanned_messages` (
    `gmail_msg_id` VARCHAR(128) PRIMARY KEY,
    `incident_ref` VARCHAR(32) NULL,
    `verdict` VARCHAR(32) NOT NULL,
    `scanned_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
