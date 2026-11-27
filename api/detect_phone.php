<?php
/**
 * API: Fraudulent Phone Number Investigation Endpoint
 * POST /api/detect_phone.php
 */
header('Content-Type: application/json; charset=utf-8');

require_once __DIR__ . '/../includes/engine/autoload.php';
require_once __DIR__ . '/../auth/auth.php';

$user = requireApiLogin();

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['success' => false, 'error' => 'Method not allowed.']);
    exit;
}

fg_enforce_rate_limit('detect_phone', 50, 60);

$raw = file_get_contents('php://input');
$input = json_decode($raw, true);
if (!is_array($input)) {
    $input = $_POST;
}
fg_require_csrf($input);

try {
    $phone = trim((string)($input['phone'] ?? ''));
    if ($phone === '') {
        http_response_code(400);
        echo json_encode(['success' => false, 'error' => 'Please enter a phone number to check.']);
        exit;
    }

    $user = currentUser();
    $userId = $user ? (int)$user['id'] : null;

    $engine = new \FraudGuard\Engine\FraudDetectionEngine(getDB());
    $result = $engine->analyzePhone($phone, $userId, true);

    echo json_encode([
        'success' => true,
        'data'    => $result,
    ]);
} catch (\Throwable $e) {
    error_log('detect_phone error: ' . $e->getMessage());
    http_response_code(500);
    echo json_encode(['success' => false, 'error' => 'Phone investigation encountered an internal error.']);
}
