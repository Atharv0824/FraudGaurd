<?php
/**
 * API: Detection History Endpoint
 * GET    /api/detection_history.php              -> List/filter detection scans
 * GET    /api/detection_history.php?scan_ref=... -> Full investigation report for one scan
 * DELETE /api/detection_history.php              -> Delete eligible history owned by current user (or admin)
 */
header('Content-Type: application/json; charset=utf-8');

require_once __DIR__ . '/../includes/engine/autoload.php';
require_once __DIR__ . '/../auth/auth.php';

$pdo = getDB();
$user = currentUser();
$isAdmin = $user && (($user['role'] ?? '') === 'admin');
$userId = $user ? (int)$user['id'] : null;

try {
    if ($_SERVER['REQUEST_METHOD'] === 'GET') {
        $scanRef = trim((string)($_GET['scan_ref'] ?? ''));
        if ($scanRef !== '') {
            $svc = new \FraudGuard\Engine\DetectionResultService($pdo);
            $detail = $svc->getDetectionByRef($scanRef);
            if (!$detail) {
                http_response_code(404);
                echo json_encode(['success' => false, 'error' => 'Detection scan not found.']);
                exit;
            }
            // Authorization: admin sees all; logged-in user sees own or public/anonymous scans from same session/null user
            if (!$isAdmin && $detail['user_id'] !== null && (int)$detail['user_id'] !== $userId) {
                http_response_code(403);
                echo json_encode(['success' => false, 'error' => 'Access denied for this detection record.']);
                exit;
            }
            echo json_encode(['success' => true, 'data' => $detail]);
            exit;
        }

        $type      = trim((string)($_GET['type'] ?? 'all'));
        $riskLevel = trim((string)($_GET['risk_level'] ?? 'all'));
        $search    = trim((string)($_GET['search'] ?? ''));
        $limit     = max(1, min(100, (int)($_GET['limit'] ?? 40)));
        $offset    = max(0, (int)($_GET['offset'] ?? 0));

        $where = [];
        $params = [];

        if (!$isAdmin) {
            if ($userId !== null) {
                $where[] = "(user_id = :uid OR user_id IS NULL)";
                $params['uid'] = $userId;
            } else {
                $where[] = "(user_id IS NULL AND ip_address = :cip)";
                $params['cip'] = fg_client_ip();
            }
        }

        if ($type !== '' && $type !== 'all') {
            $where[] = "detection_type = :dtype";
            $params['dtype'] = $type;
        }
        if ($riskLevel !== '' && $riskLevel !== 'all') {
            $where[] = "risk_level = :rlevel";
            $params['rlevel'] = $riskLevel;
        }
        if ($search !== '') {
            $where[] = "(scan_ref LIKE :s1 OR input_summary LIKE :s2 OR summary_text LIKE :s3)";
            $params['s1'] = "%{$search}%";
            $params['s2'] = "%{$search}%";
            $params['s3'] = "%{$search}%";
        }

        $whereClause = count($where) > 0 ? 'WHERE ' . implode(' AND ', $where) : '';

        $countStmt = $pdo->prepare("SELECT COUNT(*) FROM detection_history {$whereClause}");
        $countStmt->execute($params);
        $total = (int)$countStmt->fetchColumn();

        $sql = "
            SELECT id, scan_ref, user_id, detection_type, input_summary, risk_score, risk_level,
                   classification, status, external_status, summary_text, recommended_action,
                   linked_incident_ref, created_at
            FROM detection_history
            {$whereClause}
            ORDER BY created_at DESC, id DESC
            LIMIT {$limit} OFFSET {$offset}
        ";
        $stmt = $pdo->prepare($sql);
        $stmt->execute($params);
        $rows = $stmt->fetchAll();

        echo json_encode([
            'success' => true,
            'total'   => $total,
            'data'    => $rows,
        ]);
        exit;
    }

    if ($_SERVER['REQUEST_METHOD'] === 'DELETE') {
        $raw = file_get_contents('php://input');
        $input = json_decode($raw, true) ?? $_GET;
        fg_require_csrf(is_array($input) ? $input : null);

        $scanRef = trim((string)($input['scan_ref'] ?? $_GET['scan_ref'] ?? ''));
        if ($scanRef === '') {
            http_response_code(400);
            echo json_encode(['success' => false, 'error' => 'scan_ref is required.']);
            exit;
        }

        $stmt = $pdo->prepare("SELECT id, user_id, ip_address, linked_incident_ref FROM detection_history WHERE scan_ref = ? LIMIT 1");
        $stmt->execute([$scanRef]);
        $row = $stmt->fetch();
        if (!$row) {
            http_response_code(404);
            echo json_encode(['success' => false, 'error' => 'Detection record not found.']);
            exit;
        }

        // Only admin or record owner (or same-IP anonymous session) can delete, and not if linked to an active incident
        $isOwner = ($userId !== null && (int)$row['user_id'] === $userId)
            || ($row['user_id'] === null && $row['ip_address'] === fg_client_ip());

        if (!$isAdmin && !$isOwner) {
            http_response_code(403);
            echo json_encode(['success' => false, 'error' => 'You are not authorized to delete this record.']);
            exit;
        }
        if (!empty($row['linked_incident_ref']) && !$isAdmin) {
            http_response_code(400);
            echo json_encode(['success' => false, 'error' => 'Records linked to an official incident docket cannot be deleted.']);
            exit;
        }

        $pdo->prepare("DELETE FROM detection_history WHERE id = ?")->execute([$row['id']]);
        echo json_encode(['success' => true, 'message' => "Detection {$scanRef} deleted."]);
        exit;
    }

    http_response_code(405);
    echo json_encode(['success' => false, 'error' => 'Method not allowed.']);
} catch (\Throwable $e) {
    error_log('detection_history error: ' . $e->getMessage());
    http_response_code(500);
    echo json_encode(['success' => false, 'error' => 'Failed to process detection history request.']);
}
