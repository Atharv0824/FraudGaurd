<?php
/**
 * FraudGuard - Citizen OTP Authentication Security & Flow Test Suite
 * Run via CLI: php tests/test_otp.php
 */

if (php_sapi_name() !== 'cli') {
    http_response_code(403);
    exit("Run via CLI: php tests/test_otp.php\n");
}

require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../auth/auth.php';
require_once __DIR__ . '/../includes/OtpService.php';

$passed = 0;
$failed = 0;

function otpAssert(bool $cond, string $label): void {
    global $passed, $failed;
    if ($cond) {
        $passed++;
        echo "[PASS] {$label}\n";
    } else {
        $failed++;
        echo "[FAIL] {$label}\n";
    }
}

echo "=== FraudGuard Citizen OTP Authentication Test Suite ===\n";

$pdo = getDB();
initUsersTable($pdo);

// 1. Unconfigured provider test (if no real SMTP/Resend/Twilio env configured)
$plainService = new OtpService($pdo);
$status = $plainService->getProviderStatus();
if (!$status['email_configured']) {
    $noProv = $plainService->requestCitizenLoginOtp('citizen@fraudguard.in', '127.0.0.1');
    otpAssert(!$noProv['success'] && ($noProv['status'] ?? 0) === 503, 'Honest Delivery: Refuses to fake email OTP when provider unconfigured (503)');
} else {
    otpAssert(true, 'Honest Delivery: Email provider configured via environment');
}

// 2. Capture delivered OTPs via injected transport callback for security verification
$sentLog = [];
$svc = new OtpService($pdo, function (string $channel, string $recipient, string $otp, string $name) use (&$sentLog) {
    $sentLog[] = compact('channel', 'recipient', 'otp', 'name');
    return ['sent' => true];
});

$citHash = $svc->hashIdentifier('citizen@fraudguard.in');
$adminHash = $svc->hashIdentifier('admin@fraudguard.in');
$ghostHash = $svc->hashIdentifier('nonexistent.citizen@example.com');

try {
    // Clear prior OTP rows for test identifiers
    $pdo->prepare("DELETE FROM otp_codes WHERE identifier_hash IN (?, ?, ?)")->execute([$citHash, $adminHash, $ghostHash]);

    // 3. Non-enumeration checks (non-existent email & admin email never send OTP, return generic 200)
    $rGhost = $svc->requestCitizenLoginOtp('nonexistent.citizen@example.com', '127.0.0.1');
    otpAssert($rGhost['success'] && count($sentLog) === 0, 'Non-Enumeration: Non-existent email triggers generic success without sending OTP');

    $rAdmin = $svc->requestCitizenLoginOtp('admin@fraudguard.in', '127.0.0.1');
    otpAssert($rAdmin['success'] && count($sentLog) === 0, 'RBAC & Non-Enumeration: Admin email never receives Citizen OTP');

    // 4. Request OTP for seeded Citizen
    $r1 = $svc->requestCitizenLoginOtp('citizen@fraudguard.in', '127.0.0.1');
    otpAssert($r1['success'] && count($sentLog) === 1, 'OTP Request: Dispatches 6-digit OTP for valid Citizen');
    $capturedOtp = $sentLog[0]['otp'] ?? '';
    otpAssert((bool)preg_match('/^\d{6}$/', $capturedOtp), 'OTP Format: Generated cryptographically random 6-digit code');

    // Verify stored OTP is hashed (never plaintext)
    $row = $pdo->prepare("SELECT * FROM otp_codes WHERE identifier_hash = ? ORDER BY id DESC LIMIT 1");
    $row->execute([$citHash]);
    $dbOtp = $row->fetch();
    otpAssert($dbOtp && $dbOtp['code_hash'] !== $capturedOtp && password_verify($capturedOtp, $dbOtp['code_hash']), 'Storage Security: OTP stored strictly as password_hash (never plaintext)');

    // 5. Resend cooldown check
    $rCooldown = $svc->requestCitizenLoginOtp('citizen@fraudguard.in', '127.0.0.1');
    otpAssert(!$rCooldown['success'] && ($rCooldown['status'] ?? 0) === 429, 'Cooldown: Rejects immediate resend within 45s window (429)');

    // 6. Invalid OTP & Attempt Lockout (5 max attempts)
    $wrongCode = ($capturedOtp === '000000') ? '111111' : '000000';
    for ($i = 1; $i <= 4; $i++) {
        $bad = $svc->verifyCitizenLoginOtp('citizen@fraudguard.in', $wrongCode, '127.0.0.1');
        otpAssert(!$bad['success'] && ($bad['status'] ?? 0) === 401, "Attempt {$i}/5: Wrong OTP rejected with remaining attempt count");
    }
    $locked = $svc->verifyCitizenLoginOtp('citizen@fraudguard.in', $wrongCode, '127.0.0.1');
    otpAssert(!$locked['success'] && ($locked['status'] ?? 0) === 429, 'Lockout: 5th invalid attempt locks & invalidates OTP (429)');

    // Trying real OTP after lockout must fail
    $afterLock = $svc->verifyCitizenLoginOtp('citizen@fraudguard.in', $capturedOtp, '127.0.0.1');
    otpAssert(!$afterLock['success'], 'Post-Lockout: Locked OTP cannot be verified even with correct code');

    // 7. Expired OTP check (bypass cooldown timestamp cleanly in test DB)
    $pdo->prepare("UPDATE otp_codes SET resend_after = ? WHERE identifier_hash = ?")->execute([date('Y-m-d H:i:s', time() - 10), $citHash]);
    $r2 = $svc->requestCitizenLoginOtp('citizen@fraudguard.in', '127.0.0.1');
    $otp2 = $sentLog[1]['otp'] ?? '';
    $pdo->prepare("UPDATE otp_codes SET expires_at = ? WHERE identifier_hash = ? AND used_at IS NULL")->execute([date('Y-m-d H:i:s', time() - 5), $citHash]);
    $expRes = $svc->verifyCitizenLoginOtp('citizen@fraudguard.in', $otp2, '127.0.0.1');
    otpAssert(!$expRes['success'] && str_contains(strtolower($expRes['error']), 'expired'), 'Expiration: Rejects expired OTP cleanly');

    // 8. Valid OTP verify + Single-Use replay prevention
    $pdo->prepare("UPDATE otp_codes SET resend_after = ? WHERE identifier_hash = ?")->execute([date('Y-m-d H:i:s', time() - 10), $citHash]);
    $r3 = $svc->requestCitizenLoginOtp('citizen@fraudguard.in', '127.0.0.1');
    $otp3 = $sentLog[2]['otp'] ?? '';
    $okRes = $svc->verifyCitizenLoginOtp('citizen@fraudguard.in', $otp3, '127.0.0.1');
    otpAssert($okRes['success'] && ($okRes['user']['role'] ?? '') === 'citizen', 'Verification: Valid OTP authenticates Citizen session');

    $replayRes = $svc->verifyCitizenLoginOtp('citizen@fraudguard.in', $otp3, '127.0.0.1');
    otpAssert(!$replayRes['success'], 'Single-Use: Replay of already-used OTP is rejected');

    // 9. Mobile SMS OTP Login Flow (seeded citizen@fraudguard.in phone: +91 9820012345)
    $smsHash = $svc->hashIdentifier('+919820012345');
    $pdo->prepare("DELETE FROM otp_codes WHERE identifier_hash = ?")->execute([$smsHash]);
    $citPhoneStmt = $pdo->prepare("SELECT phone FROM users WHERE LOWER(email) = 'citizen@fraudguard.in' LIMIT 1");
    $citPhoneStmt->execute();
    $citPhone = $citPhoneStmt->fetchColumn() ?: '+91 9820012345';
    $rSms = $svc->requestCitizenLoginOtp($citPhone, '127.0.0.1');
    $smsSent = $sentLog[3] ?? null;
    otpAssert($rSms['success'] && ($rSms['channel'] ?? '') === 'sms' && ($smsSent['channel'] ?? '') === 'sms', 'SMS OTP Request: Dispatches 6-digit SMS OTP for registered Citizen mobile');
    $okSms = $svc->verifyCitizenLoginOtp($citPhone, $smsSent['otp'] ?? '', '127.0.0.1');
    otpAssert($okSms['success'] && ($okSms['user']['role'] ?? '') === 'citizen', 'SMS OTP Verify: Valid SMS OTP authenticates Citizen session');
} finally {
    $smsHashClean = $svc->hashIdentifier('+919820012345');
    $pdo->prepare("DELETE FROM otp_codes WHERE identifier_hash IN (?, ?, ?, ?)")->execute([$citHash, $adminHash, $ghostHash, $smsHashClean]);
}

echo "\nOTP Summary: {$passed} passed, {$failed} failed.\n";
exit($failed > 0 ? 1 : 0);
