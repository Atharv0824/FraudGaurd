<?php
/**
 * API: Role-Based Notifications Endpoint
 * GET  /api/notifications.php - Fetch current user's notifications & unread count
 * POST /api/notifications.php - Mark single or all notifications as read
 */

header('Content-Type: application/json; charset=utf-8');

require_once __DIR__ . '/../auth/auth.php';
require_once __DIR__ . '/../includes/security.php';
require_once __DIR__ . '/../includes/WorkflowService.php';

$user = requireApiRole(['admin', 'officer', 'citizen']);
$pdo = getDB();
$wf = new WorkflowService($pdo);
$method = $_SERVER['REQUEST_METHOD'];

try {
    if ($method === 'GET') {
        if ($user['role'] === 'admin') {
            $wf->checkOverdueAndNotify();
        }

        $limit = max(1, min(50, (int)($_GET['limit'] ?? 20)));
        $unreadOnly = !empty($_GET['unread_only']);

        $where = 'recipient_id = :uid' . ($unreadOnly ? ' AND is_read = 0' : '');
        $stmt = $pdo->prepare("
            SELECT id, notification_type, title, message, related_request_id,
                   related_reference_id, is_read, created_at
            FROM notifications
            WHERE {$where}
            ORDER BY is_read ASC, created_at DESC, id DESC
            LIMIT {$limit}
        ");
        $stmt->execute(['uid' => (int)$user['id']]);
        $items = $stmt->fetchAll();

        $countStmt = $pdo->prepare("SELECT COUNT(*) FROM notifications WHERE recipient_id = ? AND is_read = 0");
        $countStmt->execute([(int)$user['id']]);
        $unreadCount = (int)$countStmt->fetchColumn();

        echo json_encode([
            'success'      => true,
            'unread_count' => $unreadCount,
            'data'         => $items,
        ]);
        exit;
    }

    if ($method === 'POST') {
        $raw = file_get_contents('php://input');
        $input = json_decode($raw, true) ?? $_POST;
        fg_require_csrf(is_array($input) ? $input : []);

        $action = trim((string)($input['action'] ?? 'mark_read'));

        if ($action === 'mark_all_read') {
            $pdo->prepare("UPDATE notifications SET is_read = 1 WHERE recipient_id = ? AND is_read = 0")
                ->execute([(int)$user['id']]);
            echo json_encode(['success' => true, 'unread_count' => 0]);
            exit;
        }

        if ($action === 'mark_read') {
            $notifId = (int)($input['notification_id'] ?? 0);
            if ($notifId <= 0) {
                http_response_code(400);
                echo json_encode(['success' => false, 'error' => 'Valid notification_id required.']);
                exit;
            }

            $pdo->prepare("UPDATE notifications SET is_read = 1 WHERE id = ? AND recipient_id = ?")
                ->execute([$notifId, (int)$user['id']]);

            $countStmt = $pdo->prepare("SELECT COUNT(*) FROM notifications WHERE recipient_id = ? AND is_read = 0");
            $countStmt->execute([(int)$user['id']]);

            echo json_encode([
                'success'      => true,
                'unread_count' => (int)$countStmt->fetchColumn(),
            ]);
            exit;
        }

        http_response_code(400);
        echo json_encode(['success' => false, 'error' => 'Unknown action.']);
        exit;
    }

    http_response_code(405);
    echo json_encode(['success' => false, 'error' => 'Method not allowed.']);
} catch (Throwable $e) {
    http_response_code(500);
    echo json_encode(['success' => false, 'error' => $e->getMessage()]);
}
