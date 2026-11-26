<?php
/**
 * FraudGuard - Email Fraud Analysis Bridge & Settings Helpers
 * Delegates detection directly to the unified FraudGuard\Engine\EmailAnalyzer
 * so manual and automatic Gmail scans share one engine without duplication.
 */

require_once __DIR__ . '/engine/autoload.php';

use FraudGuard\Engine\FraudDetectionEngine;
use FraudGuard\Engine\ThreatIntelligenceService;

function getDetectionEngine(?PDO $pdo = null): FraudDetectionEngine {
    static $engine = null;
    if ($engine === null) {
        $engine = new FraudDetectionEngine($pdo ?? getDB());
    }
    return $engine;
}

function initEmailGuardTables(PDO $pdo): void {
    ensureFraudDetectionSchema($pdo);
}

const SENSITIVE_APP_SETTING_KEYS = [
    'google_client_secret',
    'gemini_api_key',
    'virustotal_api_key',
    'safe_browsing_api_key',
    'phone_reputation_api_key',
    'image_ml_api_key',
    'pubsub_webhook_token',
    'smtp_pass',
    'resend_api_key',
    'twilio_auth_token',
    'fast2sms_api_key',
];

function getAppSetting(PDO $pdo, string $key, string $envFallback = ''): string {
    $intel = new ThreatIntelligenceService($pdo);
    return $intel->getSetting($key, $envFallback);
}

function setAppSetting(PDO $pdo, string $key, string $value): void {
    $intel = new ThreatIntelligenceService($pdo);
    $encrypt = in_array($key, SENSITIVE_APP_SETTING_KEYS, true);
    $intel->setSetting($key, $value, $encrypt);
}

/**
 * Validate Google OAuth 2.0 Web Client ID format (must end with .apps.googleusercontent.com, never an email)
 */
function isValidGoogleClientId(string $clientId): bool {
    $trimmed = trim($clientId);
    if ($trimmed === '' || str_contains($trimmed, '@') || str_contains($trimmed, ' ')) {
        return false;
    }
    return (bool)preg_match('/^[0-9]+-[a-z0-9._\-]+\.apps\.googleusercontent\.com$/i', $trimmed);
}

/**
 * Simple HTTP JSON/Form helper using PHP cURL (with stream fallback)
 */
function httpRequest(string $url, string $method = 'GET', array $headers = [], ?string $body = null): array {
    if (function_exists('curl_init')) {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CUSTOMREQUEST  => $method,
            CURLOPT_HTTPHEADER     => $headers,
            CURLOPT_TIMEOUT        => 20,
            CURLOPT_SSL_VERIFYPEER => true,
        ]);
        if ($body !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
        }
        $resp = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $err  = curl_error($ch);
        curl_close($ch);
        return ['status' => $code, 'body' => $resp !== false ? $resp : '', 'error' => $err];
    }

    $opts = [
        'http' => [
            'method'        => $method,
            'header'        => implode("\r\n", $headers),
            'content'       => $body ?? '',
            'timeout'       => 20,
            'ignore_errors' => true,
        ]
    ];
    $ctx = stream_context_create($opts);
    $resp = @file_get_contents($url, false, $ctx);
    $code = 0;
    if (isset($http_response_header[0]) && preg_match('/\s(\d{3})\s/', $http_response_header[0], $m)) {
        $code = (int)$m[1];
    }
    return ['status' => $code, 'body' => $resp !== false ? $resp : '', 'error' => $resp === false ? 'HTTP request failed' : ''];
}

function parseRawEmail(string $rawEml): array {
    return getDetectionEngine()->emailAnalyzer->parseMimeEmail($rawEml);
}

function analyzeEmailPayload(array $input, string $mode = 'email_manual', bool $useGemini = false): array {
    return getDetectionEngine()->emailAnalyzer->analyze($input, $mode, $useGemini);
}

/**
 * Runs Gemini enhancement if configured (kept for existing API callers).
 */
function analyzeEmailWithGemini(PDO $pdo, array $emailInput, array $heuristicResult): array {
    if (!empty($heuristicResult['ai_powered'])) {
        return $heuristicResult;
    }
    $apiKey = getAppSetting($pdo, 'gemini_api_key', 'GEMINI_API_KEY');
    if ($apiKey === '') {
        return $heuristicResult;
    }
    $mode = $heuristicResult['detection_type'] ?? 'email_manual';
    return getDetectionEngine($pdo)->emailAnalyzer->analyze($emailInput, $mode, true);
}

function autoIngestFraudEmail(PDO $pdo, array $analysis, string $rawBody, float $estimatedAmount = 0.0, string $sourceLabel = 'Auto Email Guard'): array {
    $ref = generateReferenceId();
    $now = date('Y-m-d H:i:s');
    $titleSubject = ($analysis['subject'] ?? '') !== '' ? $analysis['subject'] : 'Suspicious Fraud Email Intercepted';
    $title = '[Auto-Detected Email] ' . mb_substr($titleSubject, 0, 180);

    $suspectLines = [];
    if (!empty($analysis['sender_email'])) {
        $suspectLines[] = 'Sender Email: ' . (!empty($analysis['sender_name']) ? "{$analysis['sender_name']} <{$analysis['sender_email']}>" : $analysis['sender_email']);
    }
    if (!empty($analysis['reply_to'])) {
        $suspectLines[] = 'Reply-To: ' . $analysis['reply_to'];
    }
    if (!empty($analysis['suspicious_urls'])) {
        $suspectLines[] = 'Flagged URLs: ' . implode(', ', $analysis['suspicious_urls']);
    } elseif (!empty($analysis['extracted_urls'])) {
        $suspectLines[] = 'URLs Found: ' . implode(', ', $analysis['extracted_urls']);
    }
    if (!empty($analysis['impersonated_brand'])) {
        $suspectLines[] = 'Impersonated Entity: ' . $analysis['impersonated_brand'];
    }
    $suspectDetails = implode("\n", $suspectLines);

    $flags = $analysis['red_flags'] ?? $analysis['findings'] ?? ['Suspicious fraud pattern'];
    $desc = "Auto-flagged by {$sourceLabel} (Risk Score: {$analysis['risk_score']}/100, Level: {$analysis['risk_level']}).\n"
          . "Detected Warning Signs:\n- " . implode("\n- ", $flags)
          . "\n\nEmail Excerpt:\n" . mb_substr(trim($rawBody), 0, 800);

    $stmt = $pdo->prepare("
        INSERT INTO incidents (
            reference_id, title, category, severity, status, amount_lost, currency,
            incident_date, reporter_name, reporter_email, reporter_phone, is_anonymous,
            suspect_details, description, assigned_investigator, risk_score, ip_address, created_at, updated_at
        ) VALUES (
            :ref, :title, :cat, :sev, 'New', :amount, 'INR',
            :date, :rep_name, 'email-guard@fraudguard.in', NULL, 0,
            :suspect, :desc, 'Unassigned', :score, :ip, :created, :updated
        )
    ");

    $sev = in_array($analysis['severity'] ?? '', ['Critical', 'High', 'Medium', 'Low'], true) ? $analysis['severity'] : 'High';
    $cat = array_key_exists($analysis['category'] ?? '', FRAUD_CATEGORIES) ? $analysis['category'] : 'phishing';

    $stmt->execute([
        'ref'      => $ref,
        'title'    => $title,
        'cat'      => $cat,
        'sev'      => $sev,
        'amount'   => $estimatedAmount,
        'date'     => $now,
        'rep_name' => $sourceLabel,
        'suspect'  => $suspectDetails,
        'desc'     => $desc,
        'score'    => (int)$analysis['risk_score'],
        'ip'       => $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1',
        'created'  => $now,
        'updated'  => $now,
    ]);

    $id = (int)$pdo->lastInsertId();
    $pdo->prepare("
        INSERT INTO incident_timeline (incident_id, author, action_type, note, created_at)
        VALUES (:id, :author, 'AUTO_DETECTED', :note, :date)
    ")->execute([
        'id'     => $id,
        'author' => $sourceLabel,
        'note'   => "Incoming email automatically classified as {$analysis['verdict']} ({$analysis['risk_score']}/100) and escalated to SOC queue.",
        'date'   => $now,
    ]);

    return [
        'id'           => $id,
        'reference_id' => $ref,
        'status'       => 'New',
        'severity'     => $sev,
    ];
}

function getSimulatedIncomingEmail(?int $index = null): array {
    $samples = [
        [
            'sender_name'  => 'SBI KYC Compliance Desk',
            'sender_email' => 'sbi.kyc.alert89@gmail.com',
            'reply_to'     => 'verify-desk@sbi-kyc-secure.xyz',
            'subject'      => 'URGENT: Your SBI NetBanking Account Will Be Blocked Tonight (KYC Expired)',
            'auth_results' => 'spf=fail dkim=fail dmarc=fail',
            'body'         => "Dear Valued Customer,\nYour SBI PAN & Aadhaar KYC has expired. Your bank account will be permanently suspended within 24 hours.\nVerify immediately at https://sbi-kyc-secure.xyz/login and enter your NetBanking password and OTP to avoid account freeze.",
            'est_amount'   => 85000,
        ],
        [
            'sender_name'  => 'HDFC Bank Alerts',
            'sender_email' => 'alerts@hdfcbank.com',
            'reply_to'     => 'alerts@hdfcbank.com',
            'subject'      => 'Monthly E-Statement for your HDFC Savings Account',
            'auth_results' => 'spf=pass dkim=pass dmarc=pass',
            'body'         => "Dear Customer,\nYour monthly account statement for October is ready. Please log in via the official HDFC Bank mobile app or netbanking portal to view it. Never share your OTP, PIN, or password with anyone.",
            'est_amount'   => 0,
        ],
        [
            'sender_name'  => 'CBI Cyber Investigation Unit',
            'sender_email' => 'officer.sharma@cbi-inquiry-desk.top',
            'reply_to'     => 'escrow-verify@cbi-inquiry-desk.top',
            'subject'      => 'FINAL SUMMONS: Digital Arrest Warrant Issued for Narcotics Parcel',
            'auth_results' => 'spf=fail dmarc=fail',
            'body'         => "URGENT NOTICE FROM CBI & MUMBAI CUSTOMS:\nA FedEx parcel containing illegal passports and contraband drugs was seized under your Aadhaar. You are placed under Digital Arrest. Join Skype investigation immediately and transfer ₹4,50,000 to the RBI Verification Escrow account within 2 hours to avoid physical arrest.",
            'est_amount'   => 450000,
        ],
        [
            'sender_name'  => 'Alok Singhal (Managing Director)',
            'sender_email' => 'md.alok.exec@gmail.com',
            'reply_to'     => 'accounts.urgent@proton.me',
            'subject'      => 'Confidential Urgent RTGS Wire Transfer Required Today',
            'auth_results' => 'spf=softfail',
            'body'         => "Hi Finance Team,\nI am in a confidential board meeting. Process an urgent RTGS transfer of ₹18,50,000 immediately to our updated vendor bank account for the government tender deposit. Do not call me, reply here once paid.",
            'est_amount'   => 1850000,
        ],
        [
            'sender_name'  => 'UPPCL Billing Support',
            'sender_email' => 'support@uppcl-bill-pay.xyz',
            'reply_to'     => 'support@uppcl-bill-pay.xyz',
            'subject'      => 'Electricity Power Disconnection Tonight at 9:30 PM',
            'auth_results' => 'spf=fail',
            'body'         => "Dear Consumer, your electricity power will be disconnected tonight due to unpaid bill. Download QuickSupport-Discom.apk from http://185.220.101.42/QuickSupport-Discom.apk or install AnyDesk and pay ₹10 to keep power active.",
            'est_amount'   => 120000,
        ],
        [
            'sender_name'  => 'GitHub Notifications',
            'sender_email' => 'noreply@github.com',
            'reply_to'     => 'noreply@github.com',
            'subject'      => '[FraudGuard] Security dependency digest',
            'auth_results' => 'spf=pass dkim=pass dmarc=pass',
            'body'         => "Hello developer, there are no critical security alerts for your repository this week. Review your project settings anytime on github.com.",
            'est_amount'   => 0,
        ],
    ];

    if ($index !== null && isset($samples[$index])) {
        return $samples[$index];
    }
    return $samples[array_rand($samples)];
}
