<?php
/**
 * FraudGuard Scheduled Gmail Polling & Watch-Renewal Worker (CLI)
 * Run via cron or Windows Task Scheduler every 5 minutes:
 *   php cron/poll_gmail.php
 *
 * Serves two purposes:
 * 1. Scheduled polling fallback for environments without Google Cloud Pub/Sub HTTPS webhooks.
 * 2. Periodic Gmail Watch renewal when a Pub/Sub watch expires within 24 hours.
 */
if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("CLI execution only.\n");
}

require_once __DIR__ . '/../includes/gmail_service.php';

$pdo = getDB();
initEmailGuardTables($pdo);

echo "[" . date('Y-m-d H:i:s') . "] FraudGuard Gmail Worker started.\n";

$connections = $pdo->query("
    SELECT ec.*, ems.is_active, ems.pubsub_topic, ems.watch_expiration, ems.retry_count
    FROM email_connections ec
    LEFT JOIN email_monitoring_state ems ON ems.connection_id = ec.id
    WHERE ec.provider = 'gmail' AND ec.status = 'connected'
      AND (ec.monitoring_mode IN ('polling', 'pubsub') OR ems.is_active = 1)
")->fetchAll();

if (empty($connections)) {
    echo "No active Gmail monitoring connections found.\n";
    exit(0);
}

foreach ($connections as $conn) {
    echo "Processing {$conn['email_address']} (mode: {$conn['monitoring_mode']})...\n";
    $tokenInfo = gmailGetValidTokenForConnection($pdo, $conn);
    if (!empty($tokenInfo['error'])) {
        echo "  Error: {$tokenInfo['error']}\n";
        $pdo->prepare("UPDATE email_monitoring_state SET last_error = ?, retry_count = retry_count + 1, updated_at = CURRENT_TIMESTAMP WHERE connection_id = ?")
            ->execute([$tokenInfo['error'], $conn['id']]);
        continue;
    }
    $token = $tokenInfo['token'];

    // Renew Gmail watch if in pubsub mode and expiring within 24 hours
    if ($conn['monitoring_mode'] === 'pubsub' && !empty($conn['pubsub_topic'])) {
        $exp = (int)($conn['watch_expiration'] ?? 0);
        if ($exp > 0 && ($exp - time()) < 86400) {
            $watchResp = httpRequest(
                'https://gmail.googleapis.com/gmail/v1/users/me/watch',
                'POST',
                ['Authorization: Bearer ' . $token, 'Content-Type: application/json'],
                json_encode(['topicName' => $conn['pubsub_topic'], 'labelIds' => ['INBOX']])
            );
            $wData = json_decode($watchResp['body'], true);
            if ($watchResp['status'] === 200 && !empty($wData['historyId'])) {
                $newExp = isset($wData['expiration']) ? (int)floor((int)$wData['expiration'] / 1000) : (time() + 6 * 86400);
                $pdo->prepare("UPDATE email_monitoring_state SET watch_history_id = ?, watch_expiration = ?, updated_at = CURRENT_TIMESTAMP WHERE connection_id = ?")
                    ->execute([(string)$wData['historyId'], $newExp, $conn['id']]);
                echo "  Renewed Gmail watch until " . date('Y-m-d H:i:s', $newExp) . "\n";
            }
        }
    }

    // Poll unread inbox messages (for polling mode or catch-up)
    $listResp = httpRequest(
        'https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults=10&q=' . urlencode('in:inbox is:unread'),
        'GET',
        ['Authorization: Bearer ' . $token]
    );

    if ($listResp['status'] !== 200) {
        $err = 'Gmail poll HTTP ' . $listResp['status'];
        echo "  {$err}\n";
        $pdo->prepare("UPDATE email_monitoring_state SET last_error = ?, retry_count = retry_count + 1, updated_at = CURRENT_TIMESTAMP WHERE connection_id = ?")
            ->execute([$err, $conn['id']]);
        continue;
    }

    $lData = json_decode($listResp['body'], true);
    $scanned = 0;
    foreach (($lData['messages'] ?? []) as $m) {
        $res = gmailFetchAndScanMessage($pdo, $token, $conn, $m['id'], true, 'Gmail Scheduled Poll');
        if ($res !== null) {
            $scanned++;
        }
    }

    $pdo->prepare("UPDATE email_monitoring_state SET last_poll_at = CURRENT_TIMESTAMP, last_error = NULL, retry_count = 0, updated_at = CURRENT_TIMESTAMP WHERE connection_id = ?")
        ->execute([$conn['id']]);
    $pdo->prepare("UPDATE email_connections SET last_sync_at = CURRENT_TIMESTAMP WHERE id = ?")->execute([$conn['id']]);
    $pdo->prepare("INSERT INTO notification_logs (user_id, channel, event_type, reference_id, payload_json, status) VALUES (?, 'cron_poll', 'GMAIL_POLL_RUN', ?, ?, 'completed')")
        ->execute([$conn['user_id'], $conn['email_address'], json_encode(['scanned' => $scanned])]);

    echo "  Scanned {$scanned} message(s).\n";
}

echo "[" . date('Y-m-d H:i:s') . "] Worker finished.\n";
