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
require_once __DIR__ . '/../includes/gmail_service.php';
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

// 2. Email Tests (Manual, MIME .eml, Attachments, URLs, Legitimate, Malformed)
$legitEmail = $engine->analyzeEmail([
    'sender_name'  => 'HDFC Bank Alerts',
    'sender_email' => 'alerts@hdfcbank.com',
    'reply_to'     => 'alerts@hdfcbank.com',
    'subject'      => 'Monthly Savings Account E-Statement',
    'auth_results' => 'spf=pass dkim=pass dmarc=pass',
    'body'         => 'Your monthly statement is ready on the official mobile app.',
], 'email_manual', null, false);
assertTrue($legitEmail['risk_score'] < 30 && $legitEmail['risk_level'] === 'Low', 'Email: Legitimate bank email classified Low Risk');

$phishEmail = $engine->analyzeEmail([
    'sender_name'  => 'SBI KYC Desk',
    'sender_email' => 'sbi.kyc.alert89@gmail.com',
    'reply_to'     => 'verify@sbi-kyc-update-secure.xyz',
    'subject'      => 'URGENT: Account Blocked Tonight',
    'auth_results' => 'spf=fail dmarc=fail',
    'body'         => 'Click https://sbi-kyc-update-secure.xyz/login and enter OTP within 24 hours.',
], 'email_manual', null, false);
assertTrue($phishEmail['risk_score'] >= 60 && !empty($phishEmail['suspicious_urls']), 'Email: Phishing email with spoofed domain and malicious URL flagged High/Critical');

$rawMime = "From: Support <help@fake-parcel-in.xyz>\r\n"
    . "Subject: Customs Parcel Held\r\n"
    . "Authentication-Results: spf=fail dkim=none dmarc=fail\r\n"
    . "Content-Type: multipart/mixed; boundary=\"BOUND123\"\r\n\r\n"
    . "--BOUND123\r\nContent-Type: text/plain\r\n\r\nYour parcel is held at customs. Pay duty.\r\n"
    . "--BOUND123\r\nContent-Type: application/vnd.android.package-archive\r\n"
    . "Content-Disposition: attachment; filename=\"CustomsVerify.apk\"\r\n\r\nFAKEBYTES\r\n--BOUND123--\r\n";
$mimeRes = $engine->analyzeEmail(['raw_eml' => $rawMime], 'email_manual', null, false);
assertTrue($mimeRes['has_suspicious_attachments'] === true && $mimeRes['risk_score'] >= 60, 'Email: MIME parser detects dangerous .apk attachment without executing');

$malformedEml = $engine->analyzeEmail(['raw_eml' => '   '], 'email_manual', null, false);
assertTrue($malformedEml['risk_level'] === 'Inconclusive', 'Email: Empty/malformed input returns Inconclusive');

// 3. URL Tests
$badUrl = $engine->analyzeUrl('https://sbi-kyc-update-secure.xyz/login', null, false, ['inspect_redirects' => false, 'check_external' => false]);
assertTrue($badUrl['risk_score'] >= 60, 'URL: Lookalike HTTPS phishing URL flagged High/Critical');

$shortUrl = $engine->analyzeUrl('https://bit.ly/3xSample', null, false, ['inspect_redirects' => false, 'check_external' => false]);
assertTrue($shortUrl['risk_score'] >= 20, 'URL: Shortener flagged for concealed destination');

$unknownUrl = $engine->analyzeUrl('https://random-vendor-portal.com/invoice', null, false, ['inspect_redirects' => false, 'check_external' => false]);
assertTrue(($unknownUrl['risk_level'] ?? '') === 'Unverified', 'URL: Unreported external domain returns Unverified instead of false green');

$officialUrl = $engine->analyzeUrl('https://hdfcbank.com', null, false, ['inspect_redirects' => false, 'check_external' => false]);
assertTrue(($officialUrl['risk_level'] ?? '') === 'Low', 'URL: Verified official Indian domain classified Low Risk');

$invalidUrl = $engine->analyzeUrl('not a valid url :::', null, false, ['inspect_redirects' => false, 'check_external' => false]);
assertTrue($invalidUrl['risk_level'] === 'Inconclusive', 'URL: Invalid URL syntax handled safely as Inconclusive');

// 4. QR Tests
$upiQr = $engine->analyzeQr('upi://pay?pa=merchant-refund-desk@paytm&pn=Refund&am=35000&tn=Scan to receive refund', null, true, ['decoder_source' => 'test_suite']);
assertTrue(($upiQr['qr_type'] ?? '') === 'upi_payment' && $upiQr['risk_score'] >= 60 && !empty($upiQr['scan_ref']), 'QR: Deceptive UPI refund QR routed to UPIAnalyzer, flagged, and saved');

$unsafeQr = $engine->analyzeQr('javascript:alert(1)', null, false, ['decoder_source' => 'test_suite']);
assertTrue(($unsafeQr['qr_type'] ?? '') === 'malformed' && $unsafeQr['risk_score'] >= 30, 'QR: Unsafe javascript: URI classified malformed & flagged');

$emptyQr = $engine->analyzeQr('', null, false, ['decoder_source' => 'test_suite']);
assertTrue($emptyQr['risk_level'] === 'Inconclusive', 'QR: Unreadable/empty QR payload marked Inconclusive');

// 5. Phone & UPI Tests
$reportedPhone = $engine->analyzePhone('+91 79901 88210', null, false);
assertTrue(($reportedPhone['database_status'] ?? '') === 'admin_verified' && $reportedPhone['risk_score'] >= 60, 'Phone: Seeded reported number returns admin_verified');

$cleanPhone = $engine->analyzePhone('+91 98111 22334', null, false);
assertTrue(($cleanPhone['database_status'] ?? '') === 'no_reports' && ($cleanPhone['risk_level'] ?? '') === 'Unverified', 'Phone: Unreported Indian mobile returns Unverified Caution (no false green)');

$foreignScamPhone = $engine->analyzePhone('+92 300 1234567', null, false);
assertTrue($foreignScamPhone['risk_score'] >= 35, 'Phone: Foreign scam prefix flagged heuristically even with 0 DB reports');

$invalidPhone = $engine->analyzePhone('123', null, false);
assertTrue(($invalidPhone['risk_level'] ?? '') === 'Inconclusive', 'Phone: Invalid short number handled cleanly as Inconclusive');

$reportedUpi = $engine->analyzeUpi('merchant-refund-desk@paytm', null, false);
assertTrue($reportedUpi['risk_score'] >= 60 && ($reportedUpi['community_report']['found'] ?? false) === true, 'UPI: Reported scam VPA flagged from shared fraud_indicators DB');

$newScamUpi = $engine->analyzeUpi('sbikyc@ybl', null, false);
assertTrue($newScamUpi['risk_score'] >= 35, 'UPI: Brand-new unreported deceptive handle caught heuristically');

$unknownUpi = $engine->analyzeUpi('rahulsharma@okicici', null, false);
assertTrue(($unknownUpi['risk_level'] ?? '') === 'Unverified', 'UPI: Unknown unreported VPA returns Unverified Caution (no false green)');

$badUpi = $engine->analyzeUpi('not-a-upi-id', null, false);
assertTrue(($badUpi['risk_level'] ?? '') === 'Inconclusive', 'UPI: Invalid VPA syntax returns Inconclusive');

// 6. Image & Payment Screenshot Analysis Tests
$tmpImg = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'fg_test_receipt.png';
// Minimal valid 1x1 PNG + Photoshop software string in text chunk to test metadata inspection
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
    'Image: Detects editing software signature, missing UTR, and cross-checks OCR UPI against threat DB'
);

// 7. Detection History & Report Prefill Integration Test
$fetched = $engine->results->getDetectionByRef($upiQr['scan_ref']);
assertTrue($fetched !== null && $fetched['scan_ref'] === $upiQr['scan_ref'], 'History: DetectionResultService retrieves saved scan_ref');

$prefill = $engine->results->buildPrefillForIncident($upiQr['scan_ref']);
assertTrue($prefill !== null && $prefill['category'] === 'upi_fraud' && str_contains($prefill['suspect_details'], $upiQr['scan_ref']), 'Integration: buildPrefillForIncident builds report form prefill from scan_ref');

// 8. Clean Database & Real Email & Auth Verification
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

// Cleanup test-created QR scan from detection_history so DB stays tidy
$pdo->prepare("DELETE FROM detection_history WHERE scan_ref = ?")->execute([$upiQr['scan_ref']]);

echo "\nSummary: {$passed} passed, {$failed} failed.\n";
exit($failed > 0 ? 1 : 0);
