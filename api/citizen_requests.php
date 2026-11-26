<?php
/**
 * API: Citizen Requests & Tracking Endpoint
 * Restricted strictly to 'citizen' role and strictly to requests submitted by that citizen.
 */

header('Content-Type: application/json; charset=utf-8');

require_once __DIR__ . '/../auth/auth.php';
require_once __DIR__ . '/../config/constants.php';

$user = requireApiRole(['citizen']);
$pdo = getDB();
$citizenId = (int)$user['id'];
$method = $_SERVER['REQUEST_METHOD'];

try {
    if ($method !== 'GET') {
        http_response_code(405);
        echo json_encode(['success' => false, 'error' => 'Method not allowed.']);
        exit;
    }

    $action = trim((string)($_GET['action'] ?? 'list'));

    if ($action === 'list') {
        $stmt = $pdo->prepare("
            SELECT i.id, i.reference_id, i.title, i.category, i.severity, i.status,
                   i.amount_lost, i.currency, i.location, i.incident_date, i.due_at,
                   i.resolution_report, i.evidence_attachment, i.risk_score,
                   i.created_at, i.updated_at,
                   o.officer_code, o.designation AS officer_designation,
                   o.department AS officer_department, o.service_area AS officer_service_area,
                   ou.name AS officer_name,
                   ra.assignment_status, ra.assigned_at, ra.accepted_at, ra.completed_at
            FROM incidents i
            LEFT JOIN officers o ON o.id = i.assigned_officer_id
            LEFT JOIN users ou ON ou.id = o.user_id
            LEFT JOIN request_assignments ra ON ra.request_id = i.id AND ra.is_active = 1
            WHERE i.citizen_id = :cid
            ORDER BY i.created_at DESC, i.id DESC
        ");
        $stmt->execute(['cid' => $citizenId]);
        $rows = $stmt->fetchAll();

        $metrics = [
            'total_requests'     => count($rows),
            'new_requests'       => 0,
            'active_requests'    => 0,
            'completed_requests' => 0,
        ];

        foreach ($rows as &$r) {
            $r['category_label'] = FRAUD_CATEGORIES[$r['category']]['label'] ?? ucfirst((string)$r['category']);
            if ($r['status'] === 'New') {
                $metrics['new_requests']++;
            }
            if (in_array($r['status'], ['Resolved', 'False Positive'], true)) {
                $metrics['completed_requests']++;
            } else {
                $metrics['active_requests']++;
            }
        }

        echo json_encode([
            'success' => true,
            'metrics' => $metrics,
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
            SELECT i.id, i.reference_id, i.title, i.category, i.severity, i.status,
                   i.amount_lost, i.currency, i.location, i.incident_date, i.description,
                   i.suspect_details, i.due_at, i.resolution_report, i.evidence_attachment,
                   i.risk_score, i.citizen_id, i.created_at, i.updated_at,
                   o.officer_code, o.designation AS officer_designation,
                   o.department AS officer_department, o.service_area AS officer_service_area,
                   o.availability AS officer_availability,
                   ou.name AS officer_name,
                   ra.assignment_status, ra.instructions AS assignment_instructions,
                   ra.assigned_at, ra.accepted_at, ra.completed_at
            FROM incidents i
            LEFT JOIN officers o ON o.id = i.assigned_officer_id
            LEFT JOIN users ou ON ou.id = o.user_id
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

        if ((int)$req['citizen_id'] !== $citizenId) {
            http_response_code(403);
            echo json_encode(['success' => false, 'error' => 'Access denied: you can only view your own submitted requests.']);
            exit;
        }

        $req['category_label'] = FRAUD_CATEGORIES[$req['category']]['label'] ?? ucfirst((string)$req['category']);

        $histStmt = $pdo->prepare("
            SELECT id, updated_by_name, updated_by_role, previous_status, new_status,
                   remarks, attachment_path, created_at
            FROM request_status_history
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
} catch (Throwable $e) {
    http_response_code(500);
    echo json_encode(['success' => false, 'error' => $e->getMessage()]);
}
