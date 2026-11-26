<?php
/**
 * API: Google Cloud Pub/Sub Push Notification Endpoint for Gmail Watch
 * POST /api/gmail_pubsub.php?token=<PUBSUB_WEBHOOK_TOKEN>
 *
 * Receives push notifications when new messages arrive in watched Gmail mailboxes,
 * queries Gmail users.history.list starting at last_history_id, deduplicates,
 * scans new messages with EmailAnalyzer, and logs notifications.
 */
header('Content-Type: application/json; charset=utf-8');

require_once __DIR__ . '/../includes/gmail_service.php';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['success' => false, 'error' => 'POST required.']);
    exit;
}

$pdo = getDB();
initEmailGuardTables($pdo);

// Verify shared webhook token if configured
$expectedToken = getAppSetting($pdo, 'pubsub_webhook_token', 'PUBSUB_WEBHOOK_TOKEN');
$providedToken = (string)($_GET['token'] ?? $_SERVER['HTTP_X_FRAUDGUARD_WEBHOOK_TOKEN'] ?? '');
if ($expectedToken !== '' && !hash_equals($expectedToken, $providedToken)) {
    http_response_code(403);
    echo json_encode(['success' => false, 'error' => 'Invalid Pub/Sub webhook token.']);
    exit;
}

$raw = file_get_contents('php://input');
$envelope = json_decode($raw, true);
$encodedData = $envelope['message']['data'] ?? '';
if ($encodedData === '') {
    http_response_code(400);
    echo json_encode(['success' => false, 'error' => 'Missing Pub/Sub message.data payload.']);
    exit;
}

$decodedJson = base64_decode($encodedData, true);
$notif = json_decode((string)$decodedJson, true);
$emailAddress = strtolower(trim((string)($notif['emailAddress'] ?? '')));
$newHistoryId = (string)($notif['historyId'] ?? '');

if ($emailAddress === '' || $newHistoryId === '') {
    http_response_code(400);
    echo json_encode(['success' => false, 'error' => 'Malformed Pub/Sub notification payload.']);
    exit;
}

try {
    $stmt = $pdo->prepare("
        SELECT ec.*, ems.last_history_id, ems.retry_count
        FROM email_connections ec
        LEFT JOIN email_monitoring_state ems ON ems.connection_id = ec.id
        WHERE LOWER(ec.email_address) = ? AND ec.status = 'connected'
        ORDER BY ec.id DESC LIMIT 1
    ");
    $stmt->execute([$emailAddress]);
    $conn = $stmt->fetch();

    if (!$conn) {
        $pdo->prepare("INSERT INTO notification_logs (channel, event_type, reference_id, payload_json, status, error_message) VALUES ('pubsub', 'GMAIL_PUSH_IGNORED', ?, ?, 'ignored', 'No active connection for email')")
            ->execute([$emailAddress, $decodedJson]);
        echo json_encode(['success' => true, 'status' => 'ignored']);
        exit;
    }

    $tokenInfo = gmailGetValidTokenForConnection($pdo, $conn);
    if (!empty($tokenInfo['error'])) {
        $pdo->prepare("UPDATE email_monitoring_state SET last_error = ?, retry_count = retry_count + 1, updated_at = CURRENT_TIMESTAMP WHERE connection_id = ?")
            ->execute([$tokenInfo['error'], $conn['id']]);
        http_response_code(500);
        echo json_encode(['success' => false, 'error' => $tokenInfo['error']]);
        exit;
    }

    $accessToken = $tokenInfo['token'];
    $startHistoryId = $conn['last_history_id'] ?: $newHistoryId;

    $histResp = httpRequest(
        'https://gmail.googleapis.com/gmail/v1/users/me/history?startHistoryId=' . urlencode($startHistoryId) . '&historyTypes=messageAdded',
        'GET',
        ['Authorization: Bearer ' . $accessToken]
    );

    $msgIds = [];
    if ($histResp['status'] === 200) {
        $hData = json_decode($histResp['body'], true);
        foreach (($hData['history'] ?? []) as $h) {
            foreach (($h['messagesAdded'] ?? []) as $ma) {
                if (!empty($ma['message']['id'])) {
                    $msgIds[] = $ma['message']['id'];
                }
            }
        }
    } elseif ($histResp['status'] === 404) {
        // History ID too old: fallback to fetching 5 newest inbox messages
        $listResp = httpRequest('https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults=5&q=in%3Ainbox', 'GET', ['Authorization: Bearer ' . $accessToken]);
        if ($listResp['status'] === 200) {
            $lData = json_decode($listResp['body'], true);
            foreach (($lData['messages'] ?? []) as $m) {
                $msgIds[] = $m['id'];
            }
        }
    }

    $msgIds = array_values(array_unique($msgIds));
    $scannedCount = 0;
    foreach (array_slice($msgIds, 0, 15) as $mid) {
        $res = gmailFetchAndScanMessage($pdo, $accessToken, $conn, $mid, true, 'Gmail Pub/Sub Monitor');
        if ($res !== null) {
            $scannedCount++;
        }
    }

    $pdo->prepare("UPDATE email_monitoring_state SET last_history_id = ?, last_poll_at = CURRENT_TIMESTAMP, last_error = NULL, retry_count = 0, updated_at = CURRENT_TIMESTAMP WHERE connection_id = ?")
        ->execute([$newHistoryId, $conn['id']]);
    $pdo->prepare("UPDATE email_connections SET last_sync_at = CURRENT_TIMESTAMP WHERE id = ?")->execute([$conn['id']]);

    $pdo->prepare("INSERT INTO notification_logs (user_id, channel, event_type, reference_id, payload_json, status) VALUES (?, 'pubsub', 'GMAIL_HISTORY_PROCESSED', ?, ?, 'processed')")
        ->execute([$conn['user_id'], $newHistoryId, json_encode(['email' => $emailAddress, 'scanned' => $scannedCount])]);

    echo json_encode(['success' => true, 'scanned' => $scannedCount, 'history_id' => $newHistoryId]);
} catch (\Throwable $e) {
    error_log('gmail_pubsub error: ' . $e->getMessage());
    http_response_code(500);
    echo json_encode(['success' => false, 'error' => 'Pub/Sub processing failed.']);
}
