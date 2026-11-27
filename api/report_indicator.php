<?php
/**
 * API: Report Suspicious Phone / UPI / URL Indicator to Threat Database
 * POST /api/report_indicator.php
 * Community reports always enter as 'pending' — only admins can mark an indicator 'verified'.
 */
header('Content-Type: application/json; charset=utf-8');

require_once __DIR__ . '/../includes/engine/autoload.php';
require_once __DIR__ . '/../auth/auth.php';

requireApiLogin();

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['success' => false, 'error' => 'Method not allowed.']);
    exit;
}

fg_enforce_rate_limit('report_indicator', 20, 60);

$raw = file_get_contents('php://input');
$input = json_decode($raw, true);
if (!is_array($input)) {
    $input = $_POST;
}
fg_require_csrf($input);

try {
    $type = trim((string)($input['indicator_type'] ?? ''));
    $value = trim((string)($input['indicator_value'] ?? ''));
    $category = trim((string)($input['category'] ?? 'other'));
    $description = trim((string)($input['description'] ?? ''));
    $evidence = trim((string)($input['evidence_text'] ?? ''));

    if ($type !== 'url') {
        http_response_code(400);
        echo json_encode(['success' => false, 'error' => 'Only suspicious URL / domain indicator reports are supported.']);
        exit;
    }
    if ($value === '' || strlen($description) < 10) {
        http_response_code(400);
        echo json_encode(['success' => false, 'error' => 'Indicator value and a brief description (min 10 chars) are required.']);
        exit;
    }
    if (!array_key_exists($category, FRAUD_CATEGORIES)) {
        $category = 'other';
    }

    $engine = new \FraudGuard\Engine\FraudDetectionEngine(getDB());
    $normalized = \FraudGuard\Engine\ThreatIntelligenceService::normalizeIndicator('url', $value);

    $user = currentUser();
    $userId = $user ? (int)$user['id'] : null;

    $saved = $engine->intel->submitIndicatorReport(
        $type,
        $value,
        $normalized,
        $category,
        $description,
        $evidence,
        $userId,
        fg_client_ip()
    );

    echo json_encode([
        'success' => true,
        'message' => 'Report submitted for administrator verification (status: Pending).',
        'data'    => array_merge($saved, ['normalized_value' => $normalized]),
    ]);
} catch (\Throwable $e) {
    error_log('report_indicator error: ' . $e->getMessage());
    http_response_code(500);
    echo json_encode(['success' => false, 'error' => 'Failed to submit indicator report.']);
}
