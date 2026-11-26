-- FraudGuard Migration 003: Citizen-Officer Assignment, Status History, Notifications & RBAC
-- Compatible with MySQL 8.0+ / MariaDB 10.4+

ALTER TABLE `users`
    ADD COLUMN IF NOT EXISTS `phone` VARCHAR(32) NULL,
    ADD COLUMN IF NOT EXISTS `location` VARCHAR(160) NULL,
    ADD COLUMN IF NOT EXISTS `account_status` VARCHAR(32) NOT NULL DEFAULT 'active';

ALTER TABLE `incidents`
    ADD COLUMN IF NOT EXISTS `citizen_id` INT NULL,
    ADD COLUMN IF NOT EXISTS `location` VARCHAR(160) NULL,
    ADD COLUMN IF NOT EXISTS `assigned_officer_id` INT NULL,
    ADD COLUMN IF NOT EXISTS `due_at` DATETIME NULL,
    ADD COLUMN IF NOT EXISTS `resolution_report` TEXT NULL,
    ADD COLUMN IF NOT EXISTS `evidence_attachment` VARCHAR(255) NULL,
    ADD COLUMN IF NOT EXISTS `version` INT NOT NULL DEFAULT 1;

CREATE TABLE IF NOT EXISTS `officers` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `user_id` INT NOT NULL UNIQUE,
    `officer_code` VARCHAR(64) NOT NULL UNIQUE,
    `designation` VARCHAR(128) NOT NULL DEFAULT 'Cyber Investigation Officer',
    `department` VARCHAR(128) NOT NULL DEFAULT 'Cyber Crime Unit',
    `service_area` VARCHAR(160) NOT NULL DEFAULT 'Pan-India',
    `availability` VARCHAR(32) NOT NULL DEFAULT 'available',
    `max_active_cases` INT NOT NULL DEFAULT 12,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    CONSTRAINT `fk_officers_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `request_assignments` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `request_id` INT NOT NULL,
    `citizen_id` INT NULL,
    `officer_id` INT NOT NULL,
    `assigned_by` INT NULL,
    `assignment_status` VARCHAR(32) NOT NULL DEFAULT 'active',
    `instructions` TEXT NULL,
    `is_active` TINYINT(1) NOT NULL DEFAULT 1,
    `active_lock_request_id` INT GENERATED ALWAYS AS (CASE WHEN `is_active` = 1 THEN `request_id` ELSE NULL END) STORED,
    `assigned_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `accepted_at` DATETIME NULL,
    `completed_at` DATETIME NULL,
    UNIQUE KEY `uq_active_req_assignment` (`active_lock_request_id`),
    INDEX `idx_ra_request` (`request_id`),
    INDEX `idx_ra_officer` (`officer_id`),
    INDEX `idx_ra_citizen` (`citizen_id`),
    CONSTRAINT `fk_ra_request` FOREIGN KEY (`request_id`) REFERENCES `incidents` (`id`) ON DELETE CASCADE,
    CONSTRAINT `fk_ra_officer` FOREIGN KEY (`officer_id`) REFERENCES `officers` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `request_status_history` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `request_id` INT NOT NULL,
    `updated_by` INT NULL,
    `updated_by_name` VARCHAR(128) NOT NULL,
    `updated_by_role` VARCHAR(32) NOT NULL,
    `previous_status` VARCHAR(32) NULL,
    `new_status` VARCHAR(32) NOT NULL,
    `remarks` TEXT NOT NULL,
    `attachment_path` VARCHAR(255) NULL,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX `idx_rsh_request` (`request_id`),
    CONSTRAINT `fk_rsh_request` FOREIGN KEY (`request_id`) REFERENCES `incidents` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `notifications` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `recipient_id` INT NOT NULL,
    `notification_type` VARCHAR(64) NOT NULL,
    `title` VARCHAR(160) NOT NULL,
    `message` TEXT NOT NULL,
    `related_request_id` INT NULL,
    `related_reference_id` VARCHAR(32) NULL,
    `is_read` TINYINT(1) NOT NULL DEFAULT 0,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX `idx_notif_recipient` (`recipient_id`, `is_read`),
    INDEX `idx_notif_created` (`created_at`),
    CONSTRAINT `fk_notif_user` FOREIGN KEY (`recipient_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
