<?php
/**
 * API: QR Code Fraud Investigation Endpoint
 * POST /api/detect_qr.php
 * Accepts decoded QR payload (from ZXing/jsQR camera or image upload) and runs central URL/UPI/text analysis.
 */
header('Content-Type: application/json; charset=utf-8');

require_once __DIR__ . '/../includes/engine/autoload.php';
require_once __DIR__ . '/../auth/auth.php';

$user = requireApiLogin();
$userId = (int)$user['id'];

if ($_SERVER['REQUEST_METHOD'] === 'GET' && ($_GET['action'] ?? '') === 'csrf') {
    echo json_encode([
        'success'    => true,
        'csrf_token' => fg_csrf_token(),
    ]);
    exit;
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['success' => false, 'error' => 'Method not allowed.']);
    exit;
}

fg_enforce_rate_limit('detect_qr', 40, 60);

$raw = file_get_contents('php://input');
$input = json_decode($raw, true);
if (!is_array($input)) {
    $input = $_POST;
}
fg_require_csrf($input);

try {
    $decoded = trim((string)($input['decoded_text'] ?? ''));
    $source  = trim((string)($input['decoder_source'] ?? 'client_qr'));

    // Optional server-side QR image validation if a file was also uploaded
    if (!empty($_FILES['qr_image']) && ($_FILES['qr_image']['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_OK) {
        $size = (int)$_FILES['qr_image']['size'];
        if ($size > 5242880) {
            http_response_code(400);
            echo json_encode(['success' => false, 'error' => 'QR image exceeds maximum 5 MB upload size.']);
            exit;
        }
        $mime = fg_detect_image_mime($_FILES['qr_image']['tmp_name']);
        if (!in_array($mime, ['image/jpeg', 'image/png', 'image/webp', 'image/gif'], true)) {
            http_response_code(400);
            echo json_encode(['success' => false, 'error' => "Unsupported QR image format '" . ($mime ?: 'unknown') . "'."]);
            exit;
        }
        if ($decoded === '' && class_exists('\Zxing\QrReader')) {
            try {
                $reader = new \Zxing\QrReader($_FILES['qr_image']['tmp_name']);
                $decoded = trim((string)$reader->text());
                $source = 'server_zxing';
            } catch (\Throwable $e) {
                // Handled below if still empty
            }
        }
    }

    $user = currentUser();
    $userId = $user ? (int)$user['id'] : null;

    $engine = new \FraudGuard\Engine\FraudDetectionEngine(getDB());
    $result = $engine->analyzeQr($decoded, $userId, $decoded !== '', [
        'decoder_source' => $source,
    ]);

    echo json_encode([
        'success' => true,
        'data'    => $result,
    ], JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
} catch (\Throwable $e) {
    error_log('detect_qr error: ' . $e->getMessage());
    http_response_code(500);
    echo json_encode(['success' => false, 'error' => 'QR analysis encountered an internal error.'], JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
}
