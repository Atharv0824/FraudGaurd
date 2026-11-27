<?php
/**
 * API: Image & Fake Payment Screenshot Investigation Endpoint
 * POST /api/detect_image.php (multipart/form-data)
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

fg_enforce_rate_limit('detect_image', 20, 60);
fg_require_csrf($_POST);

try {
    if (empty($_FILES['image'])) {
        http_response_code(400);
        echo json_encode(['success' => false, 'error' => 'Please select a screenshot or image file to upload.']);
        exit;
    }

    $contextType = trim((string)($_POST['context_type'] ?? 'payment_screenshot'));
    if (!in_array($contextType, ['payment_screenshot', 'advertisement', 'receipt', 'general'], true)) {
        $contextType = 'payment_screenshot';
    }
    $clientOcr = trim((string)($_POST['client_ocr'] ?? ''));

    $user = currentUser();
    $userId = $user ? (int)$user['id'] : null;

    $engine = new \FraudGuard\Engine\FraudDetectionEngine(getDB());
    $result = $engine->analyzeImageUpload($_FILES['image'], $userId, true, [
        'context_type' => $contextType,
        'client_ocr'   => $clientOcr,
    ]);

    if (($result['classification'] ?? '') === 'invalid_input') {
        http_response_code(400);
        echo json_encode(['success' => false, 'error' => $result['summary'] ?? 'Invalid image upload.', 'data' => $result]);
        exit;
    }

    echo json_encode([
        'success' => true,
        'data'    => $result,
    ]);
} catch (\Throwable $e) {
    error_log('detect_image error: ' . $e->getMessage());
    http_response_code(500);
    echo json_encode(['success' => false, 'error' => 'Image analysis encountered an internal error.']);
}
