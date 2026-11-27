<?php
/**
 * FraudGuard - Core Security Controls
 * CSRF Protection, Encrypted Secret/Token Storage, SSRF Protection, Rate Limiting & Sanitization
 */

if (session_status() === PHP_SESSION_NONE) {
    $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');
    if (PHP_SAPI !== 'cli' && !headers_sent()) {
        session_set_cookie_params([
            'lifetime' => 0,
            'path'     => '/',
            'secure'   => $isHttps,
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
    }
    session_start();
}

/**
 * HTML output escaping helper
 */
function e(?string $value): string {
    return htmlspecialchars((string)$value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/**
 * Generate or return the per-session CSRF token
 */
function fg_csrf_token(): string {
    if (empty($_SESSION['fg_csrf_token']) || !is_string($_SESSION['fg_csrf_token'])) {
        $_SESSION['fg_csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['fg_csrf_token'];
}

/**
 * Verify CSRF token from header (X-CSRF-Token) or request body
 */
function fg_verify_csrf(?string $submittedToken = null): bool {
    if (empty($_SESSION['fg_csrf_token'])) {
        return false;
    }
    $token = $submittedToken
        ?? $_SERVER['HTTP_X_CSRF_TOKEN']
        ?? $_POST['csrf_token']
        ?? '';
    if (!is_string($token) || $token === '') {
        return false;
    }
    return hash_equals($_SESSION['fg_csrf_token'], $token);
}

/**
 * Enforce CSRF on state-changing API requests initiated by browser sessions
 */
function fg_require_csrf(?array $jsonInput = null): void {
    if (PHP_SAPI === 'cli') {
        return;
    }
    $submitted = $_SERVER['HTTP_X_CSRF_TOKEN']
        ?? ($jsonInput['csrf_token'] ?? null)
        ?? ($_POST['csrf_token'] ?? null);
    if (!fg_verify_csrf(is_string($submitted) ? $submitted : null)) {
        http_response_code(403);
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode([
            'success' => false,
            'error'   => 'Security check failed (invalid or missing CSRF token). Please refresh the page and try again.'
        ]);
        exit;
    }
}

/**
 * Load or generate 32-byte server-side encryption key for OAuth tokens & API secrets.
 * Stored outside database in config/.app_key (gitignored).
 */
function fg_get_app_key(): string {
    $envKey = getenv('FRAUDGUARD_APP_KEY');
    if (is_string($envKey) && strlen($envKey) >= 32) {
        return hash('sha256', $envKey, true);
    }

    $keyFile = __DIR__ . '/../config/.app_key';
    if (is_file($keyFile)) {
        $raw = trim((string)@file_get_contents($keyFile));
        if (strlen($raw) >= 32) {
            return hash('sha256', $raw, true);
        }
    }

    $generated = bin2hex(random_bytes(32));
    @file_put_contents($keyFile, $generated);
    @chmod($keyFile, 0600);
    return hash('sha256', $generated, true);
}

/**
 * Encrypt sensitive string (AES-256-GCM) before storing in DB
 */
function fg_encrypt(string $plaintext): string {
    if ($plaintext === '') {
        return '';
    }
    if (!function_exists('openssl_encrypt')) {
        throw new RuntimeException('OpenSSL extension is required for secure token encryption.');
    }
    $key = fg_get_app_key();
    $iv  = random_bytes(12);
    $tag = '';
    $cipher = openssl_encrypt($plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
    if ($cipher === false) {
        throw new RuntimeException('Failed to encrypt sensitive value.');
    }
    return 'enc:v1:' . base64_encode($iv . $tag . $cipher);
}

/**
 * Decrypt value stored with fg_encrypt(); transparently handles legacy plaintext if present
 */
function fg_decrypt(?string $stored): string {
    if ($stored === null || $stored === '') {
        return '';
    }
    if (!str_starts_with($stored, 'enc:v1:')) {
        return $stored;
    }
    if (!function_exists('openssl_decrypt')) {
        return '';
    }
    $raw = base64_decode(substr($stored, 7), true);
    if ($raw === false || strlen($raw) < 28) {
        return '';
    }
    $iv     = substr($raw, 0, 12);
    $tag    = substr($raw, 12, 16);
    $cipher = substr($raw, 28);
    $key    = fg_get_app_key();
    $plain  = openssl_decrypt($cipher, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
    return $plain === false ? '' : $plain;
}

/**
 * Client IP address helper
 */
function fg_client_ip(): string {
    $ip = $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';
    return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '127.0.0.1';
}

/**
 * Simple sliding-window rate limiter backed by sys_get_temp_dir()
 * Returns ['allowed' => bool, 'remaining' => int, 'retry_after' => int]
 */
function fg_rate_limit(string $bucket, int $maxRequests = 30, int $windowSeconds = 60): array {
    $ip = fg_client_ip();
    $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'fg_ratelimit';
    if (!is_dir($dir)) {
        @mkdir($dir, 0750, true);
    }
    $file = $dir . DIRECTORY_SEPARATOR . sha1($bucket . '|' . $ip) . '.json';
    $now = time();

    $timestamps = [];
    if (is_file($file)) {
        $decoded = json_decode((string)@file_get_contents($file), true);
        if (is_array($decoded)) {
            $timestamps = array_values(array_filter($decoded, fn($ts) => is_int($ts) && ($now - $ts) < $windowSeconds));
        }
    }

    if (count($timestamps) >= $maxRequests) {
        $oldest = min($timestamps);
        $retry = max(1, $windowSeconds - ($now - $oldest));
        return ['allowed' => false, 'remaining' => 0, 'retry_after' => $retry];
    }

    $timestamps[] = $now;
    @file_put_contents($file, json_encode($timestamps), LOCK_EX);
    return ['allowed' => true, 'remaining' => max(0, $maxRequests - count($timestamps)), 'retry_after' => 0];
}

/**
 * Enforce rate limit and return HTTP 429 JSON on exceed
 */
function fg_enforce_rate_limit(string $bucket, int $maxRequests = 30, int $windowSeconds = 60): void {
    if (PHP_SAPI === 'cli') {
        return;
    }
    $res = fg_rate_limit($bucket, $maxRequests, $windowSeconds);
    if (!$res['allowed']) {
        http_response_code(429);
        header('Retry-After: ' . $res['retry_after']);
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode([
            'success' => false,
            'error'   => "Rate limit exceeded. Please wait {$res['retry_after']} seconds before trying again."
        ]);
        exit;
    }
}

/**
 * SSRF Protection: Check if an IPv4/IPv6 address is public (not private, loopback, link-local, reserved)
 */
function fg_is_public_ip(string $ip): bool {
    if (!filter_var($ip, FILTER_VALIDATE_IP)) {
        return false;
    }
    if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
        return false;
    }
    // Explicitly check IPv6 ULA / link-local / loopback / IPv4-mapped private
    if (str_contains($ip, ':')) {
        $low = strtolower($ip);
        if ($low === '::1' || $low === '::' || str_starts_with($low, 'fe80:') || str_starts_with($low, 'fc') || str_starts_with($low, 'fd')) {
            return false;
        }
        if (str_starts_with($low, '::ffff:')) {
            $v4 = substr($low, 7);
            return filter_var($v4, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false;
        }
    }
    // Block CGNAT 100.64.0.0/10 and 0.0.0.0/8
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        $long = ip2long($ip);
        if ($long === false) {
            return false;
        }
        $u = sprintf('%u', $long);
        $cgnatStart = sprintf('%u', ip2long('100.64.0.0'));
        $cgnatEnd   = sprintf('%u', ip2long('100.127.255.255'));
        if ($u >= $cgnatStart && $u <= $cgnatEnd) {
            return false;
        }
        $zeroEnd = sprintf('%u', ip2long('0.255.255.255'));
        if ($u <= $zeroEnd) {
            return false;
        }
    }
    return true;
}

/**
 * SSRF Protection: Validate a URL scheme, host, port, and DNS resolution before server-side fetch
 * Returns ['safe' => bool, 'reason' => string, 'resolved_ips' => string[]]
 */
function fg_validate_url_for_ssrf(string $url): array {
    $parts = @parse_url($url);
    if (!is_array($parts)) {
        return ['safe' => false, 'reason' => 'Malformed URL syntax.', 'resolved_ips' => []];
    }

    $scheme = strtolower($parts['scheme'] ?? '');
    if (!in_array($scheme, ['http', 'https'], true)) {
        return ['safe' => false, 'reason' => "Disallowed URL scheme '{$scheme}'. Only HTTP/HTTPS allowed.", 'resolved_ips' => []];
    }

    $host = strtolower(trim($parts['host'] ?? '', '[]'));
    if ($host === '') {
        return ['safe' => false, 'reason' => 'Missing URL hostname.', 'resolved_ips' => []];
    }

    if (in_array($host, ['localhost', 'localhost.localdomain', 'metadata.google.internal', '169.254.169.254'], true)
        || str_ends_with($host, '.local')
        || str_ends_with($host, '.internal')) {
        return ['safe' => false, 'reason' => "Blocked internal/metadata hostname '{$host}'.", 'resolved_ips' => []];
    }

    // If host is literal IP
    if (filter_var($host, FILTER_VALIDATE_IP)) {
        if (!fg_is_public_ip($host)) {
            return ['safe' => false, 'reason' => "Blocked private/loopback/reserved IP address ({$host}).", 'resolved_ips' => [$host]];
        }
        return ['safe' => true, 'reason' => 'Public IP literal.', 'resolved_ips' => [$host]];
    }

    // Resolve DNS A / AAAA records
    $ips = [];
    $aRecords = @dns_get_record($host, DNS_A);
    if (is_array($aRecords)) {
        foreach ($aRecords as $rec) {
            if (!empty($rec['ip'])) {
                $ips[] = $rec['ip'];
            }
        }
    }
    $aaaaRecords = @dns_get_record($host, DNS_AAAA);
    if (is_array($aaaaRecords)) {
        foreach ($aaaaRecords as $rec) {
            if (!empty($rec['ipv6'])) {
                $ips[] = $rec['ipv6'];
            }
        }
    }

    if (empty($ips)) {
        $fallbackIp = @gethostbyname($host);
        if ($fallbackIp !== $host && filter_var($fallbackIp, FILTER_VALIDATE_IP)) {
            $ips[] = $fallbackIp;
        }
    }

    if (empty($ips)) {
        return ['safe' => false, 'reason' => "DNS resolution failed for host '{$host}'.", 'resolved_ips' => []];
    }

    foreach ($ips as $ip) {
        if (!fg_is_public_ip($ip)) {
            return ['safe' => false, 'reason' => "SSRF protection blocked host '{$host}' resolving to non-public IP ({$ip}).", 'resolved_ips' => $ips];
        }
    }

    return ['safe' => true, 'reason' => 'All resolved IPs are public.', 'resolved_ips' => array_values(array_unique($ips))];
}

/**
 * Detect image MIME type safely without requiring the PHP fileinfo extension.
 */
function fg_detect_image_mime(string $filePath): string {
    if ($filePath === '' || !is_file($filePath)) {
        return '';
    }
    if (class_exists('finfo')) {
        $finfo = new \finfo(FILEINFO_MIME_TYPE);
        $detected = strtolower((string)$finfo->file($filePath));
        if ($detected !== '' && $detected !== 'application/octet-stream') {
            return $detected;
        }
    }
    $imgInfo = @getimagesize($filePath);
    if (is_array($imgInfo) && !empty($imgInfo['mime'])) {
        return strtolower((string)$imgInfo['mime']);
    }
    $fh = @fopen($filePath, 'rb');
    if (!$fh) {
        return '';
    }
    $head = (string)@fread($fh, 16);
    @fclose($fh);
    if (str_starts_with($head, "\xFF\xD8\xFF")) return 'image/jpeg';
    if (str_starts_with($head, "\x89PNG\r\n\x1A\n")) return 'image/png';
    if (str_starts_with($head, 'GIF87a') || str_starts_with($head, 'GIF89a')) return 'image/gif';
    if (strlen($head) >= 12 && substr($head, 0, 4) === 'RIFF' && substr($head, 8, 4) === 'WEBP') return 'image/webp';
    return '';
}

/**
 * Generate a unique Scan Reference ID (e.g. SCN-2026-A1B2C3)
 */
function fg_generate_scan_ref(): string {
    return 'SCN-' . date('Y') . '-' . strtoupper(bin2hex(random_bytes(3)));
}

/**
 * Validate that an email address belongs to a real, non-dummy mail domain (with DNS MX verification).
 * Returns ['valid' => bool, 'error' => string]
 */
function fg_validate_real_email(string $email): array {
    $email = strtolower(trim($email));
    if ($email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
        return ['valid' => false, 'error' => 'Please enter a valid email address.'];
    }

    $atPos = strrpos($email, '@');
    if ($atPos === false) {
        return ['valid' => false, 'error' => 'Please enter a valid email address.'];
    }
    $local = substr($email, 0, $atPos);
    $domain = substr($email, $atPos + 1);

    if ($local === '' || $domain === '' || !str_contains($domain, '.') || str_contains($email, '..')) {
        return ['valid' => false, 'error' => 'Please enter a valid email address.'];
    }

    $tld = substr($domain, strrpos($domain, '.') + 1);
    if (strlen($tld) < 2) {
        return ['valid' => false, 'error' => 'Please enter a real email domain.'];
    }

    static $blockedDomains = [
        'example.com', 'example.org', 'example.net', 'test.com', 'test.in',
        'dummy.com', 'fake.com', 'sample.com', 'demo.com', 'invalid', 'localhost',
        'localdomain', 'fraudguard.in', 'mailinator.com', 'yopmail.com', 'yopmail.fr',
        'tempmail.com', 'temp-mail.org', 'temp-mail.io', '10minutemail.com',
        'guerrillamail.com', 'guerrillamail.org', 'sharklasers.com', 'trashmail.com',
        'dispostable.com', 'getnada.com', 'mohmal.com', 'maildrop.cc', 'fakeinbox.com',
        'throwawaymail.com', 'burnermail.io', 'emailondeck.com',
    ];
    foreach ($blockedDomains as $bad) {
        if ($domain === $bad || str_ends_with($domain, '.' . $bad)) {
            return ['valid' => false, 'error' => "Dummy, reserved, or disposable email domains (@{$domain}) are not allowed. Please use a real email address."];
        }
    }

    // Verify real mail server (MX record) when DNS is reachable
    static $dnsReachable = null;
    if ($dnsReachable === null) {
        $dnsReachable = @checkdnsrr('gmail.com', 'MX');
    }
    if ($dnsReachable) {
        $hasMx = @checkdnsrr($domain, 'MX');
        if (!$hasMx) {
            $mxRecords = @dns_get_record($domain, DNS_MX);
            $hasMx = is_array($mxRecords) && count($mxRecords) > 0;
        }
        if (!$hasMx) {
            return ['valid' => false, 'error' => "Email domain '@{$domain}' does not exist or cannot receive mail. Please enter a real email address."];
        }
    }

    return ['valid' => true, 'error' => ''];
}

if (!defined('SENSITIVE_APP_SETTING_KEYS')) {
    define('SENSITIVE_APP_SETTING_KEYS', [
        'virustotal_api_key',
        'safe_browsing_api_key',
        'image_ml_api_key',
        'smtp_pass',
        'resend_api_key',
        'twilio_auth_token',
        'fast2sms_api_key',
    ]);
}

function getAppSetting(PDO $pdo, string $key, string $envFallback = ''): string {
    $intel = new \FraudGuard\Engine\ThreatIntelligenceService($pdo);
    return $intel->getSetting($key, $envFallback);
}

function setAppSetting(PDO $pdo, string $key, string $value): void {
    $intel = new \FraudGuard\Engine\ThreatIntelligenceService($pdo);
    $encrypt = in_array($key, SENSITIVE_APP_SETTING_KEYS, true);
    $intel->setSetting($key, $value, $encrypt);
}
