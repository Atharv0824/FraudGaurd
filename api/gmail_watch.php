<?php
/**
 * API: Gmail Automatic Monitoring Watch & Polling Control
 * POST /api/gmail_watch.php
 * Actions: register_watch | stop_watch | enable_polling | status
 */
header('Content-Type: application/json; charset=utf-8');

require_once __DIR__ . '/../includes/gmail_service.php';
require_once __DIR__ . '/../auth/auth.php';

$pdo = getDB();
initEmailGuardTables($pdo);
$user = currentUser();
$userId = $user ? (int)$user['id'] : null;

$raw = file_get_contents('php://input');
$input = json_decode($raw, true) ?? $_POST;
$action = trim((string)($_GET['action'] ?? $input['action'] ?? 'status'));

try {
    $auth = gmailGetActiveConnectionAndToken($pdo, $userId);
    if (!empty($auth['error'])) {
        http_response_code(400);
        echo json_encode(['success' => false, 'error' => $auth['error']]);
        exit;
    }
    $token = $auth['token'];
    $conn  = $auth['connection'];

    if ($action === 'status') {
        $st = $pdo->prepare("SELECT * FROM email_monitoring_state WHERE connection_id = ? LIMIT 1");
        $st->execute([$conn['id']]);
        $row = $st->fetch();
        echo json_encode([
            'success'         => true,
            'monitoring_mode' => $conn['monitoring_mode'],
            'state'           => $row ?: null,
        ]);
        exit;
    }

    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        http_response_code(405);
        echo json_encode(['success' => false, 'error' => 'Method not allowed.']);
        exit;
    }
    fg_require_csrf($input);

    if ($action === 'register_watch') {
        $topic = trim((string)($input['pubsub_topic'] ?? getAppSetting($pdo, 'gmail_pubsub_topic', 'GMAIL_PUBSUB_TOPIC')));
        if ($topic === '' || !str_starts_with($topic, 'projects/')) {
            http_response_code(400);
            echo json_encode([
                'success' => false,
                'error'   => 'A valid Google Cloud Pub/Sub topic (projects/<project-id>/topics/<topic-name>) is required to register Gmail Watch. Use "Enable Scheduled Polling Fallback" for local environments without Pub/Sub.'
            ]);
            exit;
        }
        setAppSetting($pdo, 'gmail_pubsub_topic', $topic);

        $watchResp = httpRequest(
            'https://gmail.googleapis.com/gmail/v1/users/me/watch',
            'POST',
            ['Authorization: Bearer ' . $token, 'Content-Type: application/json'],
            json_encode([
                'topicName' => $topic,
                'labelIds'  => ['INBOX'],
            ])
        );

        $wData = json_decode($watchResp['body'], true);
        if ($watchResp['status'] !== 200 || empty($wData['historyId'])) {
            $errMsg = $wData['error']['message'] ?? ($watchResp['error'] ?: 'HTTP ' . $watchResp['status']);
            $pdo->prepare("INSERT OR REPLACE INTO email_monitoring_state (connection_id, gmail_email, pubsub_topic, is_active, last_error, retry_count, updated_at) VALUES (?, ?, ?, 0, ?, 1, CURRENT_TIMESTAMP)")
                ->execute([$conn['id'], $conn['email_address'], $topic, $errMsg]);
            http_response_code(502);
            echo json_encode(['success' => false, 'error' => 'Gmail watch registration failed: ' . $errMsg]);
            exit;
        }

        $histId = (string)$wData['historyId'];
        $expSec = isset($wData['expiration']) ? (int)floor((int)$wData['expiration'] / 1000) : (time() + 6 * 86400);

        $pdo->prepare("UPDATE email_connections SET monitoring_mode = 'pubsub', updated_at = CURRENT_TIMESTAMP WHERE id = ?")->execute([$conn['id']]);
        $exists = $pdo->prepare("SELECT id FROM email_monitoring_state WHERE connection_id = ? LIMIT 1");
        $exists->execute([$conn['id']]);
        if ($exists->fetch()) {
            $pdo->prepare("
                UPDATE email_monitoring_state
                SET pubsub_topic = ?, watch_history_id = ?, last_history_id = ?, watch_expiration = ?, is_active = 1, last_error = NULL, retry_count = 0, updated_at = CURRENT_TIMESTAMP
                WHERE connection_id = ?
            ")->execute([$topic, $histId, $histId, $expSec, $conn['id']]);
        } else {
            $pdo->prepare("
                INSERT INTO email_monitoring_state (connection_id, gmail_email, pubsub_topic, watch_history_id, last_history_id, watch_expiration, is_active, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, 1, CURRENT_TIMESTAMP)
            ")->execute([$conn['id'], $conn['email_address'], $topic, $histId, $histId, $expSec]);
        }

        echo json_encode([
            'success'          => true,
            'message'          => 'Gmail Pub/Sub Watch registered successfully.',
            'history_id'       => $histId,
            'watch_expiration' => date('Y-m-d H:i:s', $expSec),
        ]);
        exit;
    }

    if ($action === 'enable_polling') {
        $interval = max(60, min(3600, (int)($input['polling_interval_sec'] ?? 300)));
        $pdo->prepare("UPDATE email_connections SET monitoring_mode = 'polling', updated_at = CURRENT_TIMESTAMP WHERE id = ?")->execute([$conn['id']]);
        $exists = $pdo->prepare("SELECT id FROM email_monitoring_state WHERE connection_id = ? LIMIT 1");
        $exists->execute([$conn['id']]);
        if ($exists->fetch()) {
            $pdo->prepare("UPDATE email_monitoring_state SET polling_interval_sec = ?, is_active = 1, last_error = NULL, updated_at = CURRENT_TIMESTAMP WHERE connection_id = ?")
                ->execute([$interval, $conn['id']]);
        } else {
            $pdo->prepare("INSERT INTO email_monitoring_state (connection_id, gmail_email, polling_interval_sec, is_active, updated_at) VALUES (?, ?, ?, 1, CURRENT_TIMESTAMP)")
                ->execute([$conn['id'], $conn['email_address'], $interval]);
        }

        echo json_encode([
            'success' => true,
            'message' => 'Scheduled Polling Fallback enabled. Run "php cron/poll_gmail.php" via cron or Windows Task Scheduler to fetch new emails automatically.',
        ]);
        exit;
    }

    if ($action === 'stop_watch') {
        @httpRequest('https://gmail.googleapis.com/gmail/v1/users/me/stop', 'POST', ['Authorization: Bearer ' . $token]);
        $pdo->prepare("UPDATE email_connections SET monitoring_mode = 'manual', updated_at = CURRENT_TIMESTAMP WHERE id = ?")->execute([$conn['id']]);
        $pdo->prepare("UPDATE email_monitoring_state SET is_active = 0, updated_at = CURRENT_TIMESTAMP WHERE connection_id = ?")->execute([$conn['id']]);
        echo json_encode(['success' => true, 'message' => 'Automatic Gmail monitoring stopped. Switched to manual scan mode.']);
        exit;
    }

    http_response_code(400);
    echo json_encode(['success' => false, 'error' => 'Unsupported action.']);
} catch (\Throwable $e) {
    error_log('gmail_watch error: ' . $e->getMessage());
    http_response_code(500);
    echo json_encode(['success' => false, 'error' => 'Failed to update Gmail monitoring state.']);
}
