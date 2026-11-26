<?php
/**
 * API: Assigned Officer Request Workspace Endpoint
 * Restricted strictly to 'officer' role and strictly to requests assigned to that officer.
 */

header('Content-Type: application/json; charset=utf-8');

require_once __DIR__ . '/../auth/auth.php';
require_once __DIR__ . '/../includes/security.php';
require_once __DIR__ . '/../includes/WorkflowService.php';
require_once __DIR__ . '/../config/constants.php';

$user = requireApiRole(['officer']);
$pdo = getDB();
$wf = new WorkflowService($pdo);

$officer = $wf->getOfficerByUserId((int)$user['id']);
if (!$officer) {
    http_response_code(403);
    echo json_encode(['success' => false, 'error' => 'No officer profile is linked to this account.']);
    exit;
}

$officerId = (int)$officer['officer_id'];
$method = $_SERVER['REQUEST_METHOD'];

try {
    if ($method === 'GET') {
        $action = trim((string)($_GET['action'] ?? 'list'));

        if ($action === 'list') {
            $statusFilter = trim((string)($_GET['status'] ?? 'all'));
            $where = ['i.assigned_officer_id = :oid'];
            $params = ['oid' => $officerId];

            if ($statusFilter !== '' && $statusFilter !== 'all') {
                $where[] = 'i.status = :status';
                $params['status'] = $statusFilter;
            }

            $sql = "
                SELECT i.id, i.reference_id, i.title, i.category, i.severity, i.status,
                       i.amount_lost, i.currency, i.location, i.incident_date,
                       i.is_anonymous, i.reporter_name, i.reporter_email, i.reporter_phone,
                       i.suspect_details, i.description, i.due_at, i.resolution_report,
                       i.evidence_attachment, i.version, i.risk_score, i.created_at, i.updated_at,
                       ra.assignment_status, ra.instructions, ra.assigned_at, ra.accepted_at, ra.completed_at
                FROM incidents i
                LEFT JOIN request_assignments ra ON ra.request_id = i.id AND ra.is_active = 1
                WHERE " . implode(' AND ', $where) . "
                ORDER BY
                    CASE WHEN i.status IN ('Resolved', 'False Positive') THEN 1 ELSE 0 END,
                    CASE WHEN ra.assignment_status = 'assigned' THEN 0 ELSE 1 END,
                    i.updated_at DESC
            ";

            $stmt = $pdo->prepare($sql);
            $stmt->execute($params);
            $rows = $stmt->fetchAll();

            $now = date('Y-m-d H:i:s');
            $counts = [
                'assigned_total'      => 0,
                'awaiting_acceptance' => 0,
                'in_progress'         => 0,
                'pending_review'      => 0,
                'completed_total'     => 0,
                'overdue_count'       => 0,
            ];

            foreach ($rows as &$r) {
                if ((int)$r['is_anonymous'] === 1) {
                    $r['reporter_name'] = 'Confidential / Anonymous';
                    $r['reporter_email'] = null;
                    $r['reporter_phone'] = null;
                }
                $r['category_label'] = FRAUD_CATEGORIES[$r['category']]['label'] ?? ucfirst((string)$r['category']);
                $r['is_overdue'] = !empty($r['due_at']) && $r['due_at'] < $now && !in_array($r['status'], ['Resolved', 'False Positive'], true);

                $counts['assigned_total']++;
                if (in_array($r['status'], ['Resolved', 'False Positive'], true)) {
                    $counts['completed_total']++;
                } else {
                    if ($r['assignment_status'] === 'assigned') {
                        $counts['awaiting_acceptance']++;
                    }
                    if ($r['status'] === 'Under Investigation') {
                        $counts['in_progress']++;
                    }
                    if (in_array($r['status'], ['Pending Action', 'Escalated'], true)) {
                        $counts['pending_review']++;
                    }
                    if ($r['is_overdue']) {
                        $counts['overdue_count']++;
                    }
                }
            }

            echo json_encode([
                'success' => true,
                'officer' => $officer,
                'metrics' => $counts,
                'data'    => $rows,
            ]);
            exit;
        }

        if ($action === 'all_cases') {
            $statusFilter = trim((string)($_GET['status'] ?? 'all'));
            $where = [];
            $params = [];
            if ($statusFilter !== '' && $statusFilter !== 'all') {
                $where[] = 'i.status = :status';
                $params['status'] = $statusFilter;
            }
            $whereSql = $where ? ('WHERE ' . implode(' AND ', $where)) : '';

            $sql = "
                SELECT i.id, i.reference_id, i.title, i.category, i.severity, i.status,
                       i.amount_lost, i.currency, i.location, i.due_at, i.risk_score,
                       i.assigned_officer_id, i.assigned_investigator, i.created_at, i.updated_at,
                       o.officer_code, ou.name AS officer_name,
                       ra.assignment_status
                FROM incidents i
                LEFT JOIN officers o ON o.id = i.assigned_officer_id
                LEFT JOIN users ou ON ou.id = o.user_id
                LEFT JOIN request_assignments ra ON ra.request_id = i.id AND ra.is_active = 1
                {$whereSql}
                ORDER BY i.created_at DESC, i.id DESC
                LIMIT 100
            ";
            $stmt = $pdo->prepare($sql);
            $stmt->execute($params);
            $rows = $stmt->fetchAll();

            $now = date('Y-m-d H:i:s');
            foreach ($rows as &$r) {
                $r['category_label'] = FRAUD_CATEGORIES[$r['category']]['label'] ?? ucfirst((string)$r['category']);
                $r['is_assigned_to_me'] = ((int)($r['assigned_officer_id'] ?? 0) === $officerId);
                $r['is_overdue'] = !empty($r['due_at']) && $r['due_at'] < $now && !in_array($r['status'], ['Resolved', 'False Positive'], true);
            }

            echo json_encode([
                'success' => true,
                'data'    => $rows,
            ]);
            exit;
        }

        if ($action === 'detail') {
            $requestId = (int)($_GET['id'] ?? 0);
            if ($requestId <= 0) {
                http_response_code(400);
                echo json_encode(['success' => false, 'error' => 'Valid request id is required.']);
                exit;
            }

            $stmt = $pdo->prepare("
                SELECT i.*, ra.assignment_status, ra.instructions, ra.assigned_at, ra.accepted_at, ra.completed_at
                FROM incidents i
                LEFT JOIN request_assignments ra ON ra.request_id = i.id AND ra.is_active = 1
                WHERE i.id = ?
                LIMIT 1
            ");
            $stmt->execute([$requestId]);
            $req = $stmt->fetch();

            if (!$req) {
                http_response_code(404);
                echo json_encode(['success' => false, 'error' => 'Request not found.']);
                exit;
            }

            if ((int)($req['assigned_officer_id'] ?? 0) !== $officerId) {
                http_response_code(403);
                echo json_encode(['success' => false, 'error' => 'Access denied: this request is not assigned to you.']);
                exit;
            }

            if ((int)$req['is_anonymous'] === 1) {
                $req['reporter_name'] = 'Confidential / Anonymous';
                $req['reporter_email'] = null;
                $req['reporter_phone'] = null;
            }

            $histStmt = $pdo->prepare("
                SELECT * FROM request_status_history
                WHERE request_id = ?
                ORDER BY created_at DESC, id DESC
            ");
            $histStmt->execute([$requestId]);

            echo json_encode([
                'success'        => true,
                'request'        => $req,
                'status_history' => $histStmt->fetchAll(),
            ]);
            exit;
        }

        http_response_code(400);
        echo json_encode(['success' => false, 'error' => 'Unsupported action.']);
        exit;
    }

    if ($method === 'POST') {
        $raw = file_get_contents('php://input');
        $json = json_decode($raw, true);
        $input = is_array($json) ? $json : $_POST;
        fg_require_csrf($input);

        $action = trim((string)($input['action'] ?? ''));

        if ($action === 'set_availability') {
            $availability = trim((string)($input['availability'] ?? 'available'));
            if (!in_array($availability, ['available', 'busy', 'unavailable'], true)) {
                http_response_code(400);
                echo json_encode(['success' => false, 'error' => 'Invalid availability state.']);
                exit;
            }

            $pdo->prepare("UPDATE officers SET availability = ?, updated_at = ? WHERE id = ?")
                ->execute([$availability, date('Y-m-d H:i:s'), $officerId]);
            echo json_encode(['success' => true, 'availability' => $availability]);
            exit;
        }

        $requestId = (int)($input['request_id'] ?? 0);
        $newStatus = trim((string)($input['new_status'] ?? 'Under Investigation'));
        $remarks = trim((string)($input['remarks'] ?? ''));
        $resolutionReport = isset($input['resolution_report']) ? trim((string)$input['resolution_report']) : null;

        // Optional supporting evidence attachment upload (safe without finfo extension)
        $attachmentPath = null;
        if (!empty($_FILES['attachment']) && ($_FILES['attachment']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE) {
            $file = $_FILES['attachment'];
            if ($file['error'] !== UPLOAD_ERR_OK) {
                http_response_code(400);
                echo json_encode(['success' => false, 'error' => 'Attachment upload failed (error code ' . (int)$file['error'] . ').']);
                exit;
            }
            if ((int)$file['size'] > 5 * 1024 * 1024) {
                http_response_code(400);
                echo json_encode(['success' => false, 'error' => 'Attachment must not exceed 5 MB.']);
                exit;
            }
            $ext = strtolower(pathinfo((string)$file['name'], PATHINFO_EXTENSION));
            if (!in_array($ext, ['jpg', 'jpeg', 'png', 'pdf', 'txt'], true)) {
                http_response_code(400);
                echo json_encode(['success' => false, 'error' => 'Allowed attachment formats: jpg, jpeg, png, pdf, txt.']);
                exit;
            }

            $uploadDir = __DIR__ . '/../uploads/evidence';
            if (!is_dir($uploadDir)) {
                mkdir($uploadDir, 0775, true);
            }
            $safeName = 'req_' . $requestId . '_' . bin2hex(random_bytes(6)) . '.' . $ext;
            $destPath = $uploadDir . '/' . $safeName;
            if (!move_uploaded_file($file['tmp_name'], $destPath)) {
                http_response_code(500);
                echo json_encode(['success' => false, 'error' => 'Failed to store uploaded evidence file.']);
                exit;
            }
            $attachmentPath = 'uploads/evidence/' . $safeName;
        }

        $result = $wf->officerUpdateRequest($requestId, $user, $action, $newStatus, $remarks, $resolutionReport, $attachmentPath);
        echo json_encode([
            'success' => true,
            'message' => "Request updated to {$result['new_status']}.",
            'data'    => $result,
        ]);
        exit;
    }

    http_response_code(405);
    echo json_encode(['success' => false, 'error' => 'Method not allowed.']);
} catch (RuntimeException $e) {
    $code = $e->getCode();
    http_response_code(($code >= 400 && $code < 500) ? $code : 400);
    echo json_encode(['success' => false, 'error' => $e->getMessage()]);
} catch (Throwable $e) {
    http_response_code(500);
    echo json_encode(['success' => false, 'error' => $e->getMessage()]);
}
