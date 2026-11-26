<?php
/**
 * API: Update Incident Status & Triage Metadata
 * POST /api/update_status.php
 * Restricted to authenticated Admin or Assigned Officer accounts.
 */

header('Content-Type: application/json; charset=utf-8');

require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../config/constants.php';
require_once __DIR__ . '/../auth/auth.php';
require_once __DIR__ . '/../includes/security.php';
require_once __DIR__ . '/../includes/WorkflowService.php';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['success' => false, 'error' => 'Method not allowed.']);
    exit;
}

$user = requireApiRole(['admin', 'officer']);
$pdo = getDB();
$wf = new WorkflowService($pdo);

try {
    $raw = file_get_contents('php://input');
    $input = json_decode($raw, true) ?? $_POST;
    $input = is_array($input) ? $input : [];
    fg_require_csrf($input);

    $id = (int)($input['id'] ?? 0);
    $status = trim((string)($input['status'] ?? ''));
    $severity = trim((string)($input['severity'] ?? ''));
    $investigator = trim((string)($input['assigned_investigator'] ?? ''));
    $note = trim((string)($input['note'] ?? ''));
    $author = $user['name'] ?? trim((string)($input['author'] ?? 'SOC Analyst'));

    if (!$id) {
        http_response_code(400);
        echo json_encode(['success' => false, 'error' => 'Valid incident ID is required.']);
        exit;
    }

    $fetchStmt = $pdo->prepare("SELECT * FROM incidents WHERE id = :id");
    $fetchStmt->execute(['id' => $id]);
    $existing = $fetchStmt->fetch();

    if (!$existing) {
        http_response_code(404);
        echo json_encode(['success' => false, 'error' => 'Incident not found.']);
        exit;
    }

    // Officers may only triage requests actively assigned to them
    if ($user['role'] === 'officer') {
        $officer = $wf->getOfficerByUserId((int)$user['id']);
        if (!$officer || (int)($existing['assigned_officer_id'] ?? 0) !== (int)$officer['id']) {
            http_response_code(403);
            echo json_encode(['success' => false, 'error' => 'Access denied: You may only update cases assigned to you.']);
            exit;
        }
    }

    $updates = ['version = COALESCE(version, 1) + 1'];
    $params = ['id' => $id];
    $changesLogged = [];
    $targetStatus = $existing['status'];

    if ($status !== '' && array_key_exists($status, INCIDENT_STATUSES) && $status !== $existing['status']) {
        $updates[] = "status = :status";
        $params['status'] = $status;
        $targetStatus = $status;
        $changesLogged[] = "Status changed from '{$existing['status']}' to '{$status}'";
    }

    if ($severity !== '' && array_key_exists($severity, SEVERITY_LEVELS) && $severity !== $existing['severity']) {
        $updates[] = "severity = :severity";
        $params['severity'] = $severity;
        $changesLogged[] = "Severity adjusted from '{$existing['severity']}' to '{$severity}'";

        $newScore = calculateRiskScore($severity, (float)$existing['amount_lost'], $existing['category']);
        $updates[] = "risk_score = :risk_score";
        $params['risk_score'] = $newScore;
    }

    if ($investigator !== '' && $investigator !== $existing['assigned_investigator'] && $user['role'] === 'admin') {
        $updates[] = "assigned_investigator = :investigator";
        $params['investigator'] = $investigator;
        $changesLogged[] = "Investigator assigned: '{$investigator}'";
    }

    $now = date('Y-m-d H:i:s');
    $updates[] = "updated_at = :updated_at";
    $params['updated_at'] = $now;

    $updateSql = "UPDATE incidents SET " . implode(', ', $updates) . " WHERE id = :id";
    $pdo->prepare($updateSql)->execute($params);

    if (!empty($changesLogged) || $note !== '') {
        $actionDesc = count($changesLogged) > 0 ? implode('; ', $changesLogged) : 'Investigation note added';
        $fullNote = $actionDesc . ($note !== '' ? "\nNotes: {$note}" : '');

        $pdo->prepare("
            INSERT INTO incident_timeline (incident_id, author, action_type, note, created_at)
            VALUES (:id, :author, :action, :note, :date)
        ")->execute([
            'id'     => $id,
            'author' => $author,
            'action' => $status !== '' ? 'STATUS_CHANGE' : 'NOTE_ADDED',
            'note'   => $fullNote,
            'date'   => $now,
        ]);

        $pdo->prepare("
            INSERT INTO request_status_history (
                request_id, updated_by, updated_by_name, updated_by_role, previous_status, new_status, remarks, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ")->execute([
            $id,
            (int)$user['id'],
            $author,
            $user['role'],
            $existing['status'],
            $targetStatus,
            $fullNote,
            $now,
        ]);

        if (!empty($existing['citizen_id'])) {
            $wf->notifyUser(
                (int)$existing['citizen_id'],
                in_array($targetStatus, ['Resolved', 'False Positive'], true) ? 'REQUEST_COMPLETED' : 'REQUEST_UPDATED',
                "Update on {$existing['reference_id']}",
                "Case status is now {$targetStatus}: {$fullNote}",
                $id,
                $existing['reference_id']
            );
        }
        if ($user['role'] === 'admin' && !empty($existing['assigned_officer_id'])) {
            $offUser = $pdo->prepare("SELECT user_id FROM officers WHERE id = ?");
            $offUser->execute([(int)$existing['assigned_officer_id']]);
            if ($uid = $offUser->fetchColumn()) {
                $wf->notifyUser(
                    (int)$uid,
                    'REQUEST_UPDATED',
                    "Admin Triage Update: {$existing['reference_id']}",
                    $fullNote,
                    $id,
                    $existing['reference_id']
                );
            }
        }
    }

    if ($user['role'] === 'admin') {
        $pdo->prepare("
            INSERT INTO admin_audit_logs (admin_user_id, admin_name, action, target_type, target_id, old_value, new_value, note, ip_address, created_at)
            VALUES (?, ?, 'INCIDENT_TRIAGED', 'incident', ?, ?, ?, ?, ?, ?)
        ")->execute([
            (int)$user['id'],
            $author,
            $existing['reference_id'],
            $existing['status'],
            $targetStatus,
            $note !== '' ? $note : 'Triage update',
            fg_client_ip(),
            $now,
        ]);
    }

    $refreshedStmt = $pdo->prepare("SELECT * FROM incidents WHERE id = :id");
    $refreshedStmt->execute(['id' => $id]);

    echo json_encode([
        'success' => true,
        'message' => 'Incident updated successfully.',
        'data'    => $refreshedStmt->fetch(),
    ]);
} catch (Throwable $e) {
    http_response_code(500);
    echo json_encode(['success' => false, 'error' => $e->getMessage()]);
}
