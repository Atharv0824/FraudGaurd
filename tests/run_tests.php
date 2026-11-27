<?php
/**
 * FraudGuard - Automated Test Suite for Fraud Detection Centre, Security & Integration
 * Run via CLI: php tests/run_tests.php
 */

if (php_sapi_name() !== 'cli') {
    http_response_code(403);
    exit("Run via CLI: php tests/run_tests.php\n");
}

require_once __DIR__ . '/../includes/engine/autoload.php';
require_once __DIR__ . '/../auth/auth.php';

$passed = 0;
$failed = 0;

function assertTrue(bool $cond, string $label): void {
    global $passed, $failed;
    if ($cond) {
        $passed++;
        echo "[PASS] {$label}\n";
    } else {
        $failed++;
        echo "[FAIL] {$label}\n";
    }
}

echo "=== FraudGuard Fraud Detection Centre Test Suite ===\n";
$pdo = getDB();
$engine = new \FraudGuard\Engine\FraudDetectionEngine($pdo);

// 1. Security & Encryption Tests
$secret = 'sample-oauth-token-12345';
$enc = fg_encrypt($secret);
assertTrue($enc !== $secret && fg_decrypt($enc) === $secret, 'Security: fg_encrypt / fg_decrypt AES-256-GCM round-trip');
assertTrue(fg_validate_url_for_ssrf('http://127.0.0.1/admin')['safe'] === false, 'SSRF: blocks loopback 127.0.0.1');
assertTrue(fg_validate_url_for_ssrf('http://169.254.169.254/latest/meta-data/')['safe'] === false, 'SSRF: blocks metadata link-local IP');
assertTrue(fg_validate_url_for_ssrf('http://10.0.0.5/internal')['safe'] === false, 'SSRF: blocks RFC1918 private 10.x IP');

// 2. URL Tests
$badUrl = $engine->analyzeUrl('https://sbi-kyc-update-secure.xyz/login', null, true, ['inspect_redirects' => false, 'check_external' => false]);
assertTrue($badUrl['risk_score'] >= 60 && !empty($badUrl['scan_ref']), 'URL: Lookalike HTTPS phishing URL flagged High/Critical and saved');

$shortUrl = $engine->analyzeUrl('https://bit.ly/3xSample', null, false, ['inspect_redirects' => false, 'check_external' => false]);
assertTrue($shortUrl['risk_score'] >= 20, 'URL: Shortener flagged for concealed destination');

$unknownUrl = $engine->analyzeUrl('https://random-vendor-portal.com/invoice', null, false, ['inspect_redirects' => false, 'check_external' => false]);
assertTrue(($unknownUrl['risk_level'] ?? '') === 'Unverified', 'URL: Unreported external domain returns Unverified instead of false green');

$officialUrl = $engine->analyzeUrl('https://hdfcbank.com', null, false, ['inspect_redirects' => false, 'check_external' => false]);
assertTrue(($officialUrl['risk_level'] ?? '') === 'Low', 'URL: Verified official Indian domain classified Low Risk');

$invalidUrl = $engine->analyzeUrl('not a valid url :::', null, false, ['inspect_redirects' => false, 'check_external' => false]);
assertTrue($invalidUrl['risk_level'] === 'Inconclusive', 'URL: Invalid URL syntax handled safely as Inconclusive');

// 3. Image & Payment Screenshot Analysis Tests
$tmpImg = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'fg_test_receipt.png';
$png1x1 = base64_decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=');
file_put_contents($tmpImg, $png1x1 . "Adobe Photoshop 2025");
$imgRes = $engine->imageAnalyzer->analyzeStoredImage($tmpImg, [
    'original_name' => 'test_fake_receipt.png',
    'stored_name'   => 'test_fake_receipt.png',
    'mime'          => 'image/png',
    'size_bytes'    => filesize($tmpImg),
    'width'         => 1080,
    'height'        => 1920,
    'context_type'  => 'payment_screenshot',
    'client_ocr'    => "Payment Successful\nPaid ₹15,000 to merchant-refund-desk@paytm\n10/11/2026",
]);
@unlink($tmpImg);
assertTrue(
    !empty($imgRes['metadata_inspection']['editing_software'])
    && !empty($imgRes['matched_upi_reports'])
    && $imgRes['risk_score'] >= 70,
    'Image: Detects editing software signature, missing UTR, and cross-checks extracted indicator against threat DB'
);

// 4. Detection History & Report Prefill Integration Test
$fetched = $engine->results->getDetectionByRef($badUrl['scan_ref']);
assertTrue($fetched !== null && $fetched['scan_ref'] === $badUrl['scan_ref'], 'History: DetectionResultService retrieves saved scan_ref');

$prefill = $engine->results->buildPrefillForIncident($badUrl['scan_ref']);
assertTrue($prefill !== null && $prefill['category'] === 'phishing' && str_contains($prefill['suspect_details'], $badUrl['scan_ref']), 'Integration: buildPrefillForIncident builds report form prefill from scan_ref');

// 5. Clean Database & Real Email & Auth Verification
$incCount = (int)$pdo->query("SELECT COUNT(*) FROM incidents")->fetchColumn();
assertTrue($incCount >= 0, "Preservation: incidents table accessible ({$incCount} records)");

assertTrue(fg_validate_real_email('fake@example.com')['valid'] === false, 'EmailCheck: Rejects reserved example.com dummy email');
assertTrue(fg_validate_real_email('spam@mailinator.com')['valid'] === false, 'EmailCheck: Rejects disposable mailinator.com email');
assertTrue(fg_validate_real_email('citizen@gmail.com')['valid'] === true, 'EmailCheck: Accepts real gmail.com address');

$adminAuth = loginUser('ADMIN-MANGESH', 'Mangesh@2026', 'admin');
assertTrue($adminAuth['success'] === true && ($adminAuth['role'] ?? '') === 'admin', 'Auth: SOC Admin login works (Mangesh Sir)');

$tmpOffEmail = 'test.rbac.' . bin2hex(random_bytes(3)) . '@gmail.com';
$pdo->prepare("INSERT INTO users (name, email, username, password, role, account_status) VALUES ('RBAC Test Officer', ?, ?, ?, 'officer', 'active')")
    ->execute([$tmpOffEmail, 'TEST-RBAC-' . strtoupper(bin2hex(random_bytes(3))), password_hash('Officer@1234', PASSWORD_BCRYPT)]);
$nonAdminBlock = loginUser($tmpOffEmail, 'Officer@1234', 'admin');
$pdo->prepare("DELETE FROM user_sessions WHERE user_id IN (SELECT id FROM users WHERE email = ?)")->execute([$tmpOffEmail]);
$pdo->prepare("DELETE FROM users WHERE email = ?")->execute([$tmpOffEmail]);
assertTrue($nonAdminBlock['success'] === false, 'RBAC: Regular investigator blocked from Admin portal');

// Cleanup synthetic URL scan from detection_history
$pdo->prepare("DELETE FROM detection_history WHERE scan_ref = ?")->execute([$badUrl['scan_ref']]);

echo "\nSummary: {$passed} passed, {$failed} failed.\n";
exit($failed > 0 ? 1 : 0);
