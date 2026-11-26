<?php
/**
 * API: Citizen OTP Login Authentication Endpoint
 * POST /api/citizen_otp.php
 * Actions: request_otp, resend_otp, verify_otp
 */

header('Content-Type: application/json; charset=utf-8');

require_once __DIR__ . '/../auth/auth.php';
require_once __DIR__ . '/../includes/security.php';
require_once __DIR__ . '/../includes/OtpService.php';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['success' => false, 'error' => 'Method not allowed.']);
    exit;
}

$raw = file_get_contents('php://input');
$input = json_decode($raw, true) ?? $_POST;
$input = is_array($input) ? $input : [];

fg_require_csrf($input);

$action = trim((string)($input['action'] ?? ''));
$identifier = trim((string)($input['identifier'] ?? ''));
$ip = fg_client_ip();

$service = new OtpService();

if ($action === 'request_otp' || $action === 'resend_otp') {
    fg_enforce_rate_limit('citizen_otp_request', 12, 600);
    $result = $service->requestCitizenLoginOtp($identifier, $ip);
    http_response_code((int)($result['status'] ?? 200));
    unset($result['status']);
    echo json_encode($result);
    exit;
}

if ($action === 'verify_otp') {
    fg_enforce_rate_limit('citizen_otp_verify', 20, 600);
    $otp = trim((string)($input['otp'] ?? ''));
    $result = $service->verifyCitizenLoginOtp($identifier, $otp, $ip);
    if (!empty($result['success']) && !empty($result['user'])) {
        session_regenerate_id(true);
        $_SESSION['user_id'] = $result['user']['id'];
        $_SESSION['user']    = $result['user'];

        echo json_encode([
            'success'      => true,
            'message'      => 'Citizen session authenticated.',
            'redirect_url' => getDashboardUrlForRole('citizen'),
        ]);
        exit;
    }

    http_response_code((int)($result['status'] ?? 401));
    unset($result['status']);
    echo json_encode($result);
    exit;
}

http_response_code(400);
echo json_encode(['success' => false, 'error' => 'Invalid OTP action specified.']);
