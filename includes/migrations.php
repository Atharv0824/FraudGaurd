<?php
/**
 * FraudGuard - Safe Incremental Runtime Schema Migration (SQLite & MySQL)
 * Ensures all Fraud Detection Centre tables exist and seeds initial threat indicators.
 */

function ensureFraudDetectionSchema(PDO $pdo): void {
    static $done = false;
    if ($done) {
        return;
    }
    $done = true;

    $driver = $pdo->getAttribute(PDO::ATTR_DRIVER_NAME);

    if ($driver === 'sqlite') {
        $pdo->exec("
            CREATE TABLE IF NOT EXISTS detection_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_ref VARCHAR(32) NOT NULL UNIQUE,
                user_id INTEGER NULL,
                detection_type VARCHAR(32) NOT NULL,
                input_summary VARCHAR(512) NOT NULL,
                input_hash VARCHAR(64) NOT NULL,
                risk_score INTEGER NOT NULL DEFAULT 0,
                risk_level VARCHAR(32) NOT NULL DEFAULT 'Low',
                classification VARCHAR(64) NOT NULL DEFAULT 'inconclusive',
                status VARCHAR(32) NOT NULL DEFAULT 'completed',
                external_status VARCHAR(128) NULL,
                summary_text TEXT NULL,
                recommended_action TEXT NULL,
                raw_result_json TEXT NULL,
                linked_incident_ref VARCHAR(32) NULL,
                ip_address VARCHAR(45) NULL,
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS detection_evidence (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                detection_id INTEGER NOT NULL,
                category VARCHAR(64) NOT NULL,
                severity VARCHAR(32) NOT NULL DEFAULT 'Info',
                indicator VARCHAR(255) NULL,
                title VARCHAR(255) NOT NULL,
                detail TEXT NOT NULL,
                weight INTEGER NOT NULL DEFAULT 0,
                source VARCHAR(64) NOT NULL DEFAULT 'local_engine',
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (detection_id) REFERENCES detection_history(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS fraud_indicators (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                indicator_type VARCHAR(32) NOT NULL,
                indicator_value VARCHAR(512) NOT NULL,
                normalized_value VARCHAR(255) NOT NULL,
                total_reports INTEGER NOT NULL DEFAULT 0,
                verified_reports INTEGER NOT NULL DEFAULT 0,
                pending_reports INTEGER NOT NULL DEFAULT 0,
                disputed_reports INTEGER NOT NULL DEFAULT 0,
                verification_status VARCHAR(32) NOT NULL DEFAULT 'pending',
                primary_category VARCHAR(64) NULL,
                risk_notes TEXT NULL,
                last_reported_at DATETIME NULL,
                verified_by INTEGER NULL,
                verified_at DATETIME NULL,
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE (indicator_type, normalized_value)
            );

            CREATE TABLE IF NOT EXISTS indicator_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                indicator_id INTEGER NOT NULL,
                reporter_user_id INTEGER NULL,
                reporter_ip VARCHAR(45) NULL,
                category VARCHAR(64) NOT NULL DEFAULT 'other',
                description TEXT NOT NULL,
                evidence_text TEXT NULL,
                status VARCHAR(32) NOT NULL DEFAULT 'pending',
                reviewed_by INTEGER NULL,
                reviewed_at DATETIME NULL,
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (indicator_id) REFERENCES fraud_indicators(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS email_connections (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NULL,
                provider VARCHAR(32) NOT NULL DEFAULT 'gmail',
                email_address VARCHAR(160) NOT NULL,
                encrypted_access_token TEXT NOT NULL,
                encrypted_refresh_token TEXT NULL,
                token_expires_at INTEGER NOT NULL DEFAULT 0,
                scopes TEXT NULL,
                status VARCHAR(32) NOT NULL DEFAULT 'connected',
                monitoring_mode VARCHAR(32) NOT NULL DEFAULT 'manual',
                last_sync_at DATETIME NULL,
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS email_scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NULL,
                connection_id INTEGER NULL,
                detection_id INTEGER NULL,
                gmail_msg_id VARCHAR(128) NULL,
                sender_name VARCHAR(160) NULL,
                sender_email VARCHAR(190) NULL,
                sender_domain VARCHAR(160) NULL,
                reply_to VARCHAR(190) NULL,
                subject VARCHAR(512) NULL,
                received_at DATETIME NULL,
                auth_spf VARCHAR(32) NULL,
                auth_dkim VARCHAR(32) NULL,
                auth_dmarc VARCHAR(32) NULL,
                has_suspicious_attachments INTEGER NOT NULL DEFAULT 0,
                attachment_names TEXT NULL,
                risk_score INTEGER NOT NULL DEFAULT 0,
                risk_level VARCHAR(32) NOT NULL DEFAULT 'Low',
                verdict VARCHAR(32) NOT NULL DEFAULT 'SAFE',
                extracted_urls_json TEXT NULL,
                findings_json TEXT NULL,
                incident_ref VARCHAR(32) NULL,
                scanned_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS email_monitoring_state (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                connection_id INTEGER NOT NULL UNIQUE,
                gmail_email VARCHAR(160) NOT NULL,
                pubsub_topic VARCHAR(255) NULL,
                watch_history_id VARCHAR(64) NULL,
                watch_expiration INTEGER NULL,
                last_history_id VARCHAR(64) NULL,
                polling_interval_sec INTEGER NOT NULL DEFAULT 300,
                is_active INTEGER NOT NULL DEFAULT 0,
                last_poll_at DATETIME NULL,
                last_error TEXT NULL,
                retry_count INTEGER NOT NULL DEFAULT 0,
                updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (connection_id) REFERENCES email_connections(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS notification_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NULL,
                channel VARCHAR(32) NOT NULL,
                event_type VARCHAR(64) NOT NULL,
                reference_id VARCHAR(64) NULL,
                payload_json TEXT NULL,
                status VARCHAR(32) NOT NULL DEFAULT 'logged',
                error_message TEXT NULL,
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS admin_audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                admin_user_id INTEGER NULL,
                admin_name VARCHAR(128) NOT NULL,
                action VARCHAR(64) NOT NULL,
                target_type VARCHAR(64) NOT NULL,
                target_id VARCHAR(64) NOT NULL,
                old_value TEXT NULL,
                new_value TEXT NULL,
                note TEXT NULL,
                ip_address VARCHAR(45) NULL,
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS api_reputation_cache (
                cache_key VARCHAR(128) PRIMARY KEY,
                provider VARCHAR(64) NOT NULL,
                response_json TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS app_settings (
                setting_key VARCHAR(128) PRIMARY KEY,
                setting_value TEXT NOT NULL,
                updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS gmail_oauth_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                gmail_address VARCHAR(160) NOT NULL,
                access_token TEXT NOT NULL,
                refresh_token TEXT NULL,
                expires_at INTEGER NOT NULL DEFAULT 0,
                updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS gmail_scanned_messages (
                gmail_msg_id VARCHAR(128) PRIMARY KEY,
                incident_ref VARCHAR(32) NULL,
                verdict VARCHAR(32) NOT NULL,
                scanned_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            );

            CREATE INDEX IF NOT EXISTS idx_dh_user ON detection_history(user_id);
            CREATE INDEX IF NOT EXISTS idx_dh_type ON detection_history(detection_type);
            CREATE INDEX IF NOT EXISTS idx_dh_risk ON detection_history(risk_level);
            CREATE INDEX IF NOT EXISTS idx_dh_created ON detection_history(created_at);
            CREATE INDEX IF NOT EXISTS idx_de_detection ON detection_evidence(detection_id);
            CREATE INDEX IF NOT EXISTS idx_fi_norm ON fraud_indicators(indicator_type, normalized_value);
            CREATE INDEX IF NOT EXISTS idx_fi_status ON fraud_indicators(verification_status);
            CREATE INDEX IF NOT EXISTS idx_ir_ind ON indicator_reports(indicator_id);
            CREATE INDEX IF NOT EXISTS idx_esh_msg ON email_scan_history(gmail_msg_id);
            CREATE INDEX IF NOT EXISTS idx_esh_user ON email_scan_history(user_id);
            CREATE INDEX IF NOT EXISTS idx_aal_created ON admin_audit_logs(created_at);

            CREATE TABLE IF NOT EXISTS officers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL UNIQUE,
                officer_code VARCHAR(64) NOT NULL UNIQUE,
                designation VARCHAR(128) NOT NULL DEFAULT 'Cyber Investigation Officer',
                department VARCHAR(128) NOT NULL DEFAULT 'Cyber Crime Unit',
                service_area VARCHAR(160) NOT NULL DEFAULT 'Pan-India',
                availability VARCHAR(32) NOT NULL DEFAULT 'available',
                max_active_cases INTEGER NOT NULL DEFAULT 12,
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS request_assignments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                request_id INTEGER NOT NULL,
                citizen_id INTEGER NULL,
                officer_id INTEGER NOT NULL,
                assigned_by INTEGER NULL,
                assignment_status VARCHAR(32) NOT NULL DEFAULT 'active',
                instructions TEXT NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                assigned_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                accepted_at DATETIME NULL,
                completed_at DATETIME NULL,
                FOREIGN KEY (request_id) REFERENCES incidents(id) ON DELETE CASCADE,
                FOREIGN KEY (officer_id) REFERENCES officers(id) ON DELETE CASCADE
            );

            CREATE UNIQUE INDEX IF NOT EXISTS uq_active_request_assignment
                ON request_assignments(request_id) WHERE is_active = 1;
            CREATE INDEX IF NOT EXISTS idx_ra_officer ON request_assignments(officer_id, is_active);
            CREATE INDEX IF NOT EXISTS idx_ra_citizen ON request_assignments(citizen_id);

            CREATE TABLE IF NOT EXISTS request_status_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                request_id INTEGER NOT NULL,
                updated_by INTEGER NULL,
                updated_by_name VARCHAR(128) NOT NULL,
                updated_by_role VARCHAR(32) NOT NULL,
                previous_status VARCHAR(32) NULL,
                new_status VARCHAR(32) NOT NULL,
                remarks TEXT NOT NULL,
                attachment_path VARCHAR(255) NULL,
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (request_id) REFERENCES incidents(id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_rsh_request ON request_status_history(request_id);

            CREATE TABLE IF NOT EXISTS notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                recipient_id INTEGER NOT NULL,
                notification_type VARCHAR(64) NOT NULL,
                title VARCHAR(160) NOT NULL,
                message TEXT NOT NULL,
                related_request_id INTEGER NULL,
                related_reference_id VARCHAR(32) NULL,
                is_read INTEGER NOT NULL DEFAULT 0,
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE INDEX IF NOT EXISTS idx_notif_recipient ON notifications(recipient_id, is_read);

            CREATE TABLE IF NOT EXISTS otp_codes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                identifier_hash VARCHAR(64) NOT NULL,
                channel VARCHAR(16) NOT NULL,
                purpose VARCHAR(32) NOT NULL DEFAULT 'citizen_login',
                code_hash VARCHAR(255) NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                max_attempts INTEGER NOT NULL DEFAULT 5,
                resend_after DATETIME NOT NULL,
                expires_at DATETIME NOT NULL,
                used_at DATETIME NULL,
                ip_address VARCHAR(45) NULL,
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE INDEX IF NOT EXISTS idx_otp_lookup ON otp_codes(identifier_hash, purpose, used_at, expires_at);
        ");

        // Safe incremental columns on incidents for citizen-officer assignment workflow
        $incCols = array_column($pdo->query("PRAGMA table_info(incidents)")->fetchAll(PDO::FETCH_ASSOC), 'name');
        $addIncCols = [
            'citizen_id'          => 'ALTER TABLE incidents ADD COLUMN citizen_id INTEGER NULL',
            'location'            => 'ALTER TABLE incidents ADD COLUMN location VARCHAR(160) NULL',
            'assigned_officer_id' => 'ALTER TABLE incidents ADD COLUMN assigned_officer_id INTEGER NULL',
            'due_at'              => 'ALTER TABLE incidents ADD COLUMN due_at DATETIME NULL',
            'resolution_report'   => 'ALTER TABLE incidents ADD COLUMN resolution_report TEXT NULL',
            'evidence_attachment' => 'ALTER TABLE incidents ADD COLUMN evidence_attachment VARCHAR(255) NULL',
            'version'             => 'ALTER TABLE incidents ADD COLUMN version INTEGER NOT NULL DEFAULT 1',
        ];
        foreach ($addIncCols as $col => $alterSql) {
            if (!in_array($col, $incCols, true)) {
                $pdo->exec($alterSql);
            }
        }
    } else {
        // MySQL: check if detection_history exists, otherwise execute migration SQL
        $chk = $pdo->query("SHOW TABLES LIKE 'detection_history'")->fetch();
        if (!$chk) {
            $sqlFile = __DIR__ . '/../database/migrations/002_fraud_detection_centre.sql';
            if (is_file($sqlFile)) {
                $sql = file_get_contents($sqlFile);
                $statements = array_filter(array_map('trim', explode(";\n", $sql)));
                foreach ($statements as $stmt) {
                    if ($stmt !== '' && !str_starts_with($stmt, '--')) {
                        $pdo->exec($stmt);
                    }
                }
            }
        }
        $chkWf = $pdo->query("SHOW TABLES LIKE 'request_assignments'")->fetch();
        if (!$chkWf) {
            $wfFile = __DIR__ . '/../database/migrations/003_citizen_officer_workflow.sql';
            if (is_file($wfFile)) {
                $sql = file_get_contents($wfFile);
                $statements = array_filter(array_map('trim', explode(";\n", $sql)));
                foreach ($statements as $stmt) {
                    if ($stmt !== '' && !str_starts_with($stmt, '--')) {
                        $pdo->exec($stmt);
                    }
                }
            }
        }
        $chkOtp = $pdo->query("SHOW TABLES LIKE 'otp_codes'")->fetch();
        if (!$chkOtp) {
            $otpFile = __DIR__ . '/../database/migrations/004_otp_auth.sql';
            if (is_file($otpFile)) {
                $sql = file_get_contents($otpFile);
                $statements = array_filter(array_map('trim', explode(";\n", $sql)));
                foreach ($statements as $stmt) {
                    if ($stmt !== '' && !str_starts_with($stmt, '--')) {
                        $pdo->exec($stmt);
                    }
                }
            }
        }
    }

    seedInitialFraudIndicators($pdo);
}

/**
 * Seed initial verified/pending fraud indicators from existing demo cases
 * Only runs when fraud_indicators is empty.
 */
function seedInitialFraudIndicators(PDO $pdo): void {
    $count = (int)$pdo->query("SELECT COUNT(*) FROM fraud_indicators")->fetchColumn();
    if ($count > 0) {
        return;
    }

    $now = date('Y-m-d H:i:s');
    $yesterday = date('Y-m-d H:i:s', strtotime('-1 day'));
    $twoDays = date('Y-m-d H:i:s', strtotime('-2 days'));

    $seed = [
        [
            'type' => 'phone',
            'val' => '+91 79901 88210',
            'norm' => '+917990188210',
            'total' => 4,
            'verified' => 3,
            'pending' => 1,
            'disputed' => 0,
            'status' => 'verified',
            'cat' => 'digital_arrest',
            'notes' => 'Linked to multiple Digital Arrest impersonation calls claiming to be Mumbai Police / CBI officers (Ref: FRD-2026-H82K19).',
            'last' => $yesterday,
            'reports' => [
                ['cat' => 'digital_arrest', 'desc' => 'Caller posed as DCP Mumbai Police over Skype/phone demanding ₹4.50 Lakh RBI verification deposit.', 'ev' => 'Ref: FRD-2026-H82K19', 'status' => 'verified'],
                ['cat' => 'fake_helpline', 'desc' => 'Listed as fake airline refund helpline on spoofed search result.', 'ev' => 'Call log screenshot submitted', 'status' => 'verified'],
            ]
        ],
        [
            'type' => 'phone',
            'val' => '+91 82001 99281',
            'norm' => '+918200199281',
            'total' => 3,
            'verified' => 2,
            'pending' => 1,
            'disputed' => 0,
            'status' => 'verified',
            'cat' => 'kyc_phishing',
            'notes' => 'Used in electricity disconnection threat SMS instructing victims to install QuickSupport / AnyDesk.',
            'last' => $now,
            'reports' => [
                ['cat' => 'kyc_phishing', 'desc' => 'Sent SMS threatening power cut at 9:30 PM unless ₹10 paid via remote screen sharing.', 'ev' => 'SMS Header BZ-UPPCL', 'status' => 'verified'],
            ]
        ],
        [
            'type' => 'phone',
            'val' => '+91 76002 91823',
            'norm' => '+917600291823',
            'total' => 1,
            'verified' => 0,
            'pending' => 1,
            'disputed' => 0,
            'status' => 'pending',
            'cat' => 'upi_fraud',
            'notes' => 'Reported in OLX classifieds QR code advance scam (Ref: FRD-2026-B92E44).',
            'last' => $twoDays,
            'reports' => [
                ['cat' => 'upi_fraud', 'desc' => 'Posed as army buyer on OLX and sent QR code claiming scanning would credit ₹38,000.', 'ev' => 'Ref: FRD-2026-B92E44', 'status' => 'pending'],
            ]
        ],
        [
            'type' => 'upi',
            'val' => 'merchant-refund-desk@paytm',
            'norm' => 'merchant-refund-desk@paytm',
            'total' => 5,
            'verified' => 4,
            'pending' => 1,
            'disputed' => 0,
            'status' => 'verified',
            'cat' => 'upi_fraud',
            'notes' => 'Confirmed fraudulent UPI handle used in fake refund / OLX scan-to-receive scams.',
            'last' => $yesterday,
            'reports' => [
                ['cat' => 'upi_fraud', 'desc' => 'Disguised as merchant refund desk VPA in OLX QR code fraud.', 'ev' => 'Ref: FRD-2026-B92E44', 'status' => 'verified'],
            ]
        ],
        [
            'type' => 'upi',
            'val' => '9918273645@ybl',
            'norm' => '9918273645@ybl',
            'total' => 2,
            'verified' => 1,
            'pending' => 1,
            'disputed' => 0,
            'status' => 'verified',
            'cat' => 'job_scam',
            'notes' => 'Mule UPI VPA linked to Telegram YouTube-liking prepaid task scam (Ref: FRD-2026-M77P91).',
            'last' => $twoDays,
            'reports' => [
                ['cat' => 'job_scam', 'desc' => 'Collected ₹2.10 Lakh across tiered prepaid task deposits before blocking victim.', 'ev' => 'Ref: FRD-2026-M77P91', 'status' => 'verified'],
            ]
        ],
        [
            'type' => 'upi',
            'val' => 'pay9948@axisbank',
            'norm' => 'pay9948@axisbank',
            'total' => 2,
            'verified' => 0,
            'pending' => 2,
            'disputed' => 0,
            'status' => 'pending',
            'cat' => 'account_takeover',
            'notes' => 'Suspect beneficiary VPA flagged during SIM-swap investigation (Ref: FRD-2026-C71E90).',
            'last' => $yesterday,
            'reports' => [
                ['cat' => 'account_takeover', 'desc' => 'Unauthorized IMPS/UPI funds routed to this VPA after SIM swap.', 'ev' => 'Ref: FRD-2026-C71E90', 'status' => 'pending'],
            ]
        ],
        [
            'type' => 'url',
            'val' => 'https://sbi-kyc-update-secure.xyz',
            'norm' => 'sbi-kyc-update-secure.xyz',
            'total' => 6,
            'verified' => 5,
            'pending' => 1,
            'disputed' => 0,
            'status' => 'verified',
            'cat' => 'kyc_phishing',
            'notes' => 'Confirmed SBI credential & OTP harvesting phishing domain (Ref: FRD-2026-D44B56).',
            'last' => $now,
            'reports' => [
                ['cat' => 'kyc_phishing', 'desc' => 'Distributed via spoofed VM-SBIBNK SMS threatening account suspension.', 'ev' => 'Ref: FRD-2026-D44B56', 'status' => 'verified'],
            ]
        ],
        [
            'type' => 'url',
            'val' => 'http://media-boost-tasks-in.top',
            'norm' => 'media-boost-tasks-in.top',
            'total' => 3,
            'verified' => 2,
            'pending' => 1,
            'disputed' => 0,
            'status' => 'verified',
            'cat' => 'job_scam',
            'notes' => 'Fraudulent task-dashboard domain linked to Telegram prepaid task fraud.',
            'last' => $twoDays,
            'reports' => [
                ['cat' => 'job_scam', 'desc' => 'Used by Telegram handler @Priya_HR_GlobalMedia to collect task deposits.', 'ev' => 'Ref: FRD-2026-M77P91', 'status' => 'verified'],
            ]
        ],
        [
            'type' => 'email_domain',
            'val' => 'cbi-inquiry-desk.top',
            'norm' => 'cbi-inquiry-desk.top',
            'total' => 2,
            'verified' => 2,
            'pending' => 0,
            'disputed' => 0,
            'status' => 'verified',
            'cat' => 'digital_arrest',
            'notes' => 'Fake law enforcement impersonation domain sending fraudulent Digital Arrest summons.',
            'last' => $yesterday,
            'reports' => [
                ['cat' => 'digital_arrest', 'desc' => 'Spoofs CBI Cyber Investigation Unit demanding escrow transfers.', 'ev' => 'Email header analysis', 'status' => 'verified'],
            ]
        ]
    ];

    $insInd = $pdo->prepare("
        INSERT INTO fraud_indicators (
            indicator_type, indicator_value, normalized_value,
            total_reports, verified_reports, pending_reports, disputed_reports,
            verification_status, primary_category, risk_notes, last_reported_at,
            verified_at, created_at, updated_at
        ) VALUES (
            :type, :val, :norm,
            :total, :verified, :pending, :disputed,
            :status, :cat, :notes, :last,
            :ver_at, :created, :updated
        )
    ");

    $insRep = $pdo->prepare("
        INSERT INTO indicator_reports (
            indicator_id, reporter_user_id, reporter_ip, category, description, evidence_text, status, reviewed_at, created_at
        ) VALUES (
            :ind_id, NULL, '127.0.0.1', :cat, :desc, :ev, :status, :rev_at, :created
        )
    ");

    foreach ($seed as $item) {
        $insInd->execute([
            'type'     => $item['type'],
            'val'      => $item['val'],
            'norm'     => $item['norm'],
            'total'    => $item['total'],
            'verified' => $item['verified'],
            'pending'  => $item['pending'],
            'disputed' => $item['disputed'],
            'status'   => $item['status'],
            'cat'      => $item['cat'],
            'notes'    => $item['notes'],
            'last'     => $item['last'],
            'ver_at'   => $item['status'] === 'verified' ? $item['last'] : null,
            'created'  => $twoDays,
            'updated'  => $item['last'],
        ]);
        $indId = (int)$pdo->lastInsertId();
        foreach ($item['reports'] as $rep) {
            $insRep->execute([
                'ind_id'  => $indId,
                'cat'     => $rep['cat'],
                'desc'    => $rep['desc'],
                'ev'      => $rep['ev'],
                'status'  => $rep['status'],
                'rev_at'  => $rep['status'] === 'verified' ? $item['last'] : null,
                'created' => $item['last'],
            ]);
        }
    }
}
