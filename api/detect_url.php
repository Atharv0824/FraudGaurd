<?php
/**
 * API: Malicious URL & Website Investigation Endpoint
 * POST /api/detect_url.php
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

fg_enforce_rate_limit('detect_url', 40, 60);

$raw = file_get_contents('php://input');
$input = json_decode($raw, true);
if (!is_array($input)) {
    $input = $_POST;
}
fg_require_csrf($input);

try {
    $url = trim((string)($input['url'] ?? ''));
    if ($url === '') {
        http_response_code(400);
        echo json_encode(['success' => false, 'error' => 'Please enter a URL to investigate.']);
        exit;
    }

    $inspectRedirects = ($input['inspect_redirects'] ?? true) !== false && ($input['inspect_redirects'] ?? '1') !== '0';
    $checkExternal    = ($input['check_external'] ?? true) !== false && ($input['check_external'] ?? '1') !== '0';

    $user = currentUser();
    $userId = $user ? (int)$user['id'] : null;

    $engine = new \FraudGuard\Engine\FraudDetectionEngine(getDB());
    $result = $engine->analyzeUrl($url, $userId, true, [
        'inspect_redirects' => $inspectRedirects,
        'check_external'    => $checkExternal,
    ]);

    echo json_encode([
        'success' => true,
        'data'    => $result,
    ]);
} catch (\Throwable $e) {
    error_log('detect_url error: ' . $e->getMessage());
    http_response_code(500);
    echo json_encode(['success' => false, 'error' => 'URL analysis encountered an internal error.']);
}
