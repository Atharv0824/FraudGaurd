-- ============================================================================
-- FraudGuard Migration 002: Intelligent Fraud Detection Centre & Threat Intel
-- Target: MySQL 8.0+ / MariaDB 10.5+
-- Safe & incremental: preserves all existing tables and data.
-- ============================================================================

CREATE TABLE IF NOT EXISTS `detection_history` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `scan_ref` VARCHAR(32) NOT NULL UNIQUE,
    `user_id` INT NULL,
    `detection_type` VARCHAR(32) NOT NULL COMMENT 'url, image',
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
    `indicator_type` VARCHAR(32) NOT NULL COMMENT 'url',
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

CREATE TABLE IF NOT EXISTS `notification_logs` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `user_id` INT NULL,
    `channel` VARCHAR(32) NOT NULL COMMENT 'soc_alert',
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
