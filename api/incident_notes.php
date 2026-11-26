<?php
/**
 * API: Add Investigation Note / Timeline Entry
 * POST /api/incident_notes.php
 * Restricted to authenticated Admin or Assigned Officer accounts.
 */

header('Content-Type: application/json; charset=utf-8');

require_once __DIR__ . '/../config/database.php';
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

    $incidentId = (int)($input['incident_id'] ?? 0);
    $author = $user['name'] ?? trim((string)($input['author'] ?? 'SOC Analyst'));
    $note = trim((string)($input['note'] ?? ''));
    $actionType = trim((string)($input['action_type'] ?? 'NOTE_ADDED'));

    if (!$incidentId || $note === '') {
        http_response_code(400);
        echo json_encode(['success' => false, 'error' => 'Incident ID and note content are required.']);
        exit;
    }

    $incStmt = $pdo->prepare("SELECT * FROM incidents WHERE id = ?");
    $incStmt->execute([$incidentId]);
    $incident = $incStmt->fetch();
    if (!$incident) {
        http_response_code(404);
        echo json_encode(['success' => false, 'error' => 'Incident not found.']);
        exit;
    }

    if ($user['role'] === 'officer') {
        $officer = $wf->getOfficerByUserId((int)$user['id']);
        if (!$officer || (int)($incident['assigned_officer_id'] ?? 0) !== (int)$officer['id']) {
            http_response_code(403);
            echo json_encode(['success' => false, 'error' => 'Access denied: You may only annotate cases assigned to you.']);
            exit;
        }
    }

    $now = date('Y-m-d H:i:s');
    $stmt = $pdo->prepare("
        INSERT INTO incident_timeline (incident_id, author, action_type, note, created_at)
        VALUES (:id, :author, :action, :note, :date)
    ");
    $stmt->execute([
        'id'     => $incidentId,
        'author' => $author,
        'action' => $actionType,
        'note'   => $note,
        'date'   => $now,
    ]);

    $pdo->prepare("
        INSERT INTO request_status_history (
            request_id, updated_by, updated_by_name, updated_by_role, previous_status, new_status, remarks, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ")->execute([
        $incidentId,
        (int)$user['id'],
        $author,
        $user['role'],
        $incident['status'],
        $incident['status'],
        $note,
        $now,
    ]);

    $pdo->prepare("UPDATE incidents SET updated_at = :now WHERE id = :id")->execute(['now' => $now, 'id' => $incidentId]);

    echo json_encode([
        'success' => true,
        'message' => 'Investigation note recorded.',
        'data'    => [
            'id'          => (int)$pdo->lastInsertId(),
            'incident_id' => $incidentId,
            'author'      => $author,
            'action_type' => $actionType,
            'note'        => $note,
            'created_at'  => $now,
        ],
    ]);
} catch (Throwable $e) {
    http_response_code(500);
    echo json_encode(['success' => false, 'error' => $e->getMessage()]);
}
