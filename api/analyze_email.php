<?php
/**
 * API: Email Fraud & Phishing Detection Endpoint (Manual / Paste / .eml / Simulated / IMAP)
 * Uses unified FraudDetectionEngine\EmailAnalyzer and persists manual scans to detection_history.
 */
header('Content-Type: application/json; charset=utf-8');

require_once __DIR__ . '/../includes/email_analyzer.php';
require_once __DIR__ . '/../auth/auth.php';

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    exit;
}

$pdo = getDB();
initEmailGuardTables($pdo);
$engine = getDetectionEngine($pdo);
$user = currentUser();
$userId = $user ? (int)$user['id'] : null;

try {
    $raw = file_get_contents('php://input');
    $input = json_decode($raw, true);
    if (!is_array($input)) {
        $input = $_POST;
    }
    $action = trim((string)($_GET['action'] ?? $input['action'] ?? 'analyze'));

    // Mode 1: Simulated incoming email stream (demo mode when Gmail is not connected)
    if ($action === 'simulate_incoming') {
        $idx = isset($_GET['idx']) ? (int)$_GET['idx'] : (isset($input['idx']) ? (int)$input['idx'] : null);
        $email = getSimulatedIncomingEmail($idx);
        $analysis = $engine->emailAnalyzer->analyze($email, 'email_auto', true);
        $autoReport = ($input['auto_report'] ?? $_GET['auto_report'] ?? '1') !== '0';

        $ingested = null;
        if ($analysis['is_fraud'] && $autoReport) {
            $ingested = autoIngestFraudEmail($pdo, $analysis, $email['body'], (float)($email['est_amount'] ?? 0));
        }

        echo json_encode([
            'success'       => true,
            'mode'          => 'simulated_incoming',
            'email'         => $email,
            'analysis'      => $analysis,
            'auto_incident' => $ingested,
        ]);
        exit;
    }

    // Mode 2: Optional IMAP mailbox scan
    if ($action === 'scan_imap') {
        fg_require_csrf($input);
        if (!function_exists('imap_open')) {
            http_response_code(400);
            echo json_encode([
                'success' => false,
                'error'   => 'PHP IMAP extension (php_imap) is not enabled. Use "Connect Gmail" with Google OAuth 2.0 or the manual .eml scanner.'
            ]);
            exit;
        }

        $host = trim((string)($input['imap_host'] ?? getenv('IMAP_HOST') ?: ''));
        $imapUser = trim((string)($input['imap_user'] ?? getenv('IMAP_USER') ?: ''));
        $pass = (string)($input['imap_pass'] ?? getenv('IMAP_PASS') ?: '');
        $limit = max(1, min(15, (int)($input['limit'] ?? 5)));

        if ($host === '' || $imapUser === '' || $pass === '') {
            http_response_code(400);
            echo json_encode(['success' => false, 'error' => 'IMAP host, email username, and App Password are required.']);
            exit;
        }

        $inbox = @imap_open($host, $imapUser, $pass);
        if (!$inbox) {
            http_response_code(400);
            echo json_encode(['success' => false, 'error' => 'IMAP connection failed: ' . (imap_last_error() ?: 'Invalid credentials.')]);
            exit;
        }

        $msgNums = @imap_search($inbox, 'UNSEEN') ?: @imap_search($inbox, 'ALL') ?: [];
        rsort($msgNums);
        $msgNums = array_slice($msgNums, 0, $limit);

        $results = [];
        $autoReport = !empty($input['auto_report']);
        foreach ($msgNums as $num) {
            $rawHeader = imap_fetchheader($inbox, $num);
            $rawBody   = imap_body($inbox, $num, FT_PEEK);
            $analysis  = $engine->analyzeEmail(['raw_eml' => $rawHeader . "\n\n" . $rawBody], 'email_auto', $userId, true);

            $ingested = null;
            if ($analysis['is_fraud'] && $autoReport) {
                $ingested = autoIngestFraudEmail($pdo, $analysis, strip_tags($rawBody), 0.0, 'IMAP Auto Guard');
            }
            $results[] = ['analysis' => $analysis, 'auto_incident' => $ingested];
        }
        imap_close($inbox);

        echo json_encode(['success' => true, 'mode' => 'imap_live', 'scanned' => count($results), 'results' => $results]);
        exit;
    }

    // Mode 3: Analyze pasted email or uploaded .eml content using unified EmailAnalyzer
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        http_response_code(405);
        echo json_encode(['success' => false, 'error' => 'Method not allowed.']);
        exit;
    }

    fg_enforce_rate_limit('analyze_email', 35, 60);

    // Support direct .eml file upload as well as JSON payload
    if (!empty($_FILES['eml_file']) && ($_FILES['eml_file']['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_OK) {
        if ((int)$_FILES['eml_file']['size'] > 2097152) {
            http_response_code(400);
            echo json_encode(['success' => false, 'error' => '.eml file exceeds 2 MB limit.']);
            exit;
        }
        $input['raw_eml'] = (string)file_get_contents($_FILES['eml_file']['tmp_name']);
    }

    $rawEml      = trim((string)($input['raw_eml'] ?? ''));
    $senderEmail = trim((string)($input['sender_email'] ?? ''));
    $subject     = trim((string)($input['subject'] ?? ''));
    $body        = trim((string)($input['body'] ?? ''));

    if ($rawEml === '' && $senderEmail === '' && $subject === '' && $body === '') {
        http_response_code(400);
        echo json_encode(['success' => false, 'error' => 'Please provide email sender, subject, body, or raw .eml content.']);
        exit;
    }

    $saveHistory = ($input['save_history'] ?? '1') !== '0';
    $analysis = $engine->analyzeEmail($input, 'email_manual', $userId, $saveHistory);

    // Also record in email_scan_history when explicitly submitted (not live auto-typing unless saved)
    if ($saveHistory && !empty($analysis['detection_id'])) {
        $pdo->prepare("
            INSERT INTO email_scan_history (
                user_id, detection_id, sender_name, sender_email, sender_domain, reply_to,
                subject, received_at, auth_spf, auth_dkim, auth_dmarc,
                has_suspicious_attachments, attachment_names, risk_score, risk_level,
                verdict, extracted_urls_json, findings_json, scanned_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
        ")->execute([
            $userId,
            $analysis['detection_id'],
            mb_substr((string)($analysis['sender_name'] ?? ''), 0, 155),
            mb_substr((string)($analysis['sender_email'] ?? ''), 0, 185),
            mb_substr((string)($analysis['sender_domain'] ?? ''), 0, 155),
            mb_substr((string)($analysis['reply_to'] ?? ''), 0, 185),
            mb_substr((string)($analysis['subject'] ?? ''), 0, 500),
            $analysis['received_at'] ?? date('Y-m-d H:i:s'),
            $analysis['auth']['spf'] ?? 'not_present',
            $analysis['auth']['dkim'] ?? 'not_present',
            $analysis['auth']['dmarc'] ?? 'not_present',
            !empty($analysis['has_suspicious_attachments']) ? 1 : 0,
            implode(', ', $analysis['attachment_names'] ?? []),
            (int)$analysis['risk_score'],
            $analysis['risk_level'],
            $analysis['verdict'],
            json_encode($analysis['extracted_urls'] ?? []),
            json_encode($analysis['findings'] ?? []),
        ]);
    }

    $autoReport = !empty($input['auto_report']);
    $ingested = null;
    if ($analysis['is_fraud'] && $autoReport) {
        $textForIncident = $body !== '' ? $body : $rawEml;
        $ingested = autoIngestFraudEmail($pdo, $analysis, $textForIncident);
        if (!empty($analysis['scan_ref'])) {
            $engine->results->linkIncident($analysis['scan_ref'], $ingested['reference_id']);
        }
    }

    echo json_encode([
        'success'       => true,
        'mode'          => 'analyze',
        'analysis'      => $analysis,
        'auto_incident' => $ingested,
    ]);
} catch (\Throwable $e) {
    error_log('analyze_email error: ' . $e->getMessage());
    http_response_code(500);
    echo json_encode(['success' => false, 'error' => 'Email analysis encountered an internal error.']);
}
