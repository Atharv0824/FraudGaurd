<?php
/**
 * FraudGuard - Secure Citizen OTP Generation, Storage & Real Email/SMS Delivery Service
 *
 * Security invariants:
 * - Never hardcodes OTPs (uses random_int 100000..999999)
 * - Never stores plain-text OTPs or plain identifiers in otp_codes
 * - Uses 5-minute TTL, 45-second resend cooldown, max 5 verification attempts, and sliding-window rate limits
 * - Never fakes successful Email/SMS delivery when no real provider is configured
 * - Strictly restricts OTP login to 'citizen' accounts without exposing staff existence
 */

require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/security.php';
require_once __DIR__ . '/email_analyzer.php';

class OtpService {
    public const OTP_TTL_SECONDS = 300;       // 5 minutes
    public const RESEND_COOLDOWN_SECONDS = 45; // 45 seconds
    public const MAX_ATTEMPTS = 5;

    private PDO $pdo;
    /** @var callable|null Optional transport injector for automated tests */
    private $customTransport = null;

    public function __construct(?PDO $pdo = null, ?callable $customTransport = null) {
        $this->pdo = $pdo ?? getDB();
        $this->customTransport = $customTransport;
    }

    /**
     * Detect whether identifier is 'email' or 'sms' and normalize it safely
     */
    public function parseIdentifier(string $raw): array {
        $trimmed = trim($raw);
        if ($trimmed === '') {
            return ['valid' => false, 'error' => 'Please enter your registered email address or mobile number.'];
        }

        if (filter_var($trimmed, FILTER_VALIDATE_EMAIL)) {
            $norm = strtolower($trimmed);
            return [
                'valid'      => true,
                'channel'    => 'email',
                'normalized' => $norm,
                'masked'     => $this->maskEmail($norm),
            ];
        }

        $digits = preg_replace('/\D+/', '', $trimmed);
        // Accept 10-digit Indian mobile numbers or E.164 (11-15 digits)
        if (strlen($digits) === 10 && preg_match('/^[6-9]\d{9}$/', $digits)) {
            $e164 = '+91' . $digits;
            return [
                'valid'      => true,
                'channel'    => 'sms',
                'normalized' => $e164,
                'digits10'   => $digits,
                'masked'     => $this->maskPhone($e164),
            ];
        }
        if (strlen($digits) >= 11 && strlen($digits) <= 15) {
            $e164 = '+' . $digits;
            $digits10 = substr($digits, -10);
            return [
                'valid'      => true,
                'channel'    => 'sms',
                'normalized' => $e164,
                'digits10'   => $digits10,
                'masked'     => $this->maskPhone($e164),
            ];
        }

        return [
            'valid' => false,
            'error' => 'Enter a valid email address or 10-digit mobile number.',
        ];
    }

    public function maskEmail(string $email): string {
        [$user, $domain] = explode('@', $email, 2);
        $prefix = substr($user, 0, min(2, strlen($user)));
        return $prefix . str_repeat('*', max(2, strlen($user) - strlen($prefix))) . '@' . $domain;
    }

    public function maskPhone(string $phone): string {
        $len = strlen($phone);
        if ($len <= 4) {
            return '****';
        }
        return substr($phone, 0, 3) . str_repeat('*', max(3, $len - 7)) . substr($phone, -4);
    }

    /**
     * HMAC hash of identifier so raw PII is not duplicated in otp_codes
     */
    public function hashIdentifier(string $normalizedIdentifier): string {
        $key = getenv('FRAUDGUARD_APP_KEY') ?: ('fg-otp-' . hash('sha256', __FILE__));
        return hash_hmac('sha256', strtolower(trim($normalizedIdentifier)), $key);
    }

    /**
     * Return which delivery channels are genuinely configured on this server
     */
    public function getProviderStatus(): array {
        $smtpHost = $this->setting('smtp_host', 'SMTP_HOST');
        $smtpUser = $this->setting('smtp_user', 'SMTP_USER');
        $smtpPass = $this->setting('smtp_pass', 'SMTP_PASS');
        $resendKey = $this->setting('resend_api_key', 'RESEND_API_KEY');

        $twilioSid = $this->setting('twilio_account_sid', 'TWILIO_ACCOUNT_SID');
        $twilioToken = $this->setting('twilio_auth_token', 'TWILIO_AUTH_TOKEN');
        $twilioFrom = $this->setting('twilio_from_number', 'TWILIO_FROM_NUMBER');
        $fast2SmsKey = $this->setting('fast2sms_api_key', 'FAST2SMS_API_KEY');

        $emailConfigured = ($this->customTransport !== null)
            || ($resendKey !== '')
            || ($smtpHost !== '' && $smtpUser !== '' && $smtpPass !== '');

        $smsConfigured = ($this->customTransport !== null)
            || ($twilioSid !== '' && $twilioToken !== '' && $twilioFrom !== '')
            || ($fast2SmsKey !== '');

        return [
            'email_configured' => $emailConfigured,
            'sms_configured'   => $smsConfigured,
            'email_provider'   => $resendKey !== '' ? 'resend' : ($smtpHost !== '' ? 'smtp' : null),
            'sms_provider'     => $twilioSid !== '' ? 'twilio' : ($fast2SmsKey !== '' ? 'fast2sms' : null),
        ];
    }

    /**
     * Request or resend a 6-digit OTP for Citizen login
     */
    public function requestCitizenLoginOtp(string $rawIdentifier, string $clientIp = '127.0.0.1'): array {
        $parsed = $this->parseIdentifier($rawIdentifier);
        if (!$parsed['valid']) {
            return ['success' => false, 'status' => 400, 'error' => $parsed['error']];
        }

        $channel = $parsed['channel'];
        $providers = $this->getProviderStatus();
        $channelReady = ($channel === 'email') ? $providers['email_configured'] : $providers['sms_configured'];

        if (!$channelReady) {
            return [
                'success' => false,
                'status'  => 503,
                'code'    => 'provider_not_configured',
                'error'   => $channel === 'email'
                    ? 'Email OTP delivery is not configured on this server (SMTP or Resend API required). Configure credentials per OTP_SETUP.md or use Password Sign-In below.'
                    : 'SMS OTP delivery is not configured on this server (Twilio or Fast2SMS API required). Use your registered Email or Password Sign-In below.',
            ];
        }

        $idHash = $this->hashIdentifier($parsed['normalized']);

        // Check resend cooldown + burst abuse limits across otp_codes table
        $nowStr = date('Y-m-d H:i:s');
        $recentStmt = $this->pdo->prepare("
            SELECT resend_after, created_at FROM otp_codes
            WHERE identifier_hash = ? AND purpose = 'citizen_login' AND used_at IS NULL
            ORDER BY id DESC LIMIT 1
        ");
        $recentStmt->execute([$idHash]);
        $recent = $recentStmt->fetch();
        if ($recent && $recent['resend_after'] > $nowStr) {
            $wait = max(1, strtotime($recent['resend_after']) - time());
            return [
                'success'     => false,
                'status'      => 429,
                'retry_after' => $wait,
                'error'       => "Please wait {$wait} seconds before requesting a new OTP.",
            ];
        }

        $burstStmt = $this->pdo->prepare("
            SELECT COUNT(*) FROM otp_codes
            WHERE identifier_hash = ? AND created_at >= ?
        ");
        $burstStmt->execute([$idHash, date('Y-m-d H:i:s', time() - 900)]);
        if ((int)$burstStmt->fetchColumn() >= 5) {
            return [
                'success' => false,
                'status'  => 429,
                'error'   => 'Too many OTP requests for this account. Please try again in 15 minutes.',
            ];
        }

        // Look up eligible active citizen account WITHOUT revealing existence
        $user = $this->findCitizenByParsedIdentifier($parsed);
        if (!$user) {
            // Non-enumeration: insert subtle timing parity & return generic response
            password_hash('timing-parity-pad', PASSWORD_DEFAULT);
            return [
                'success'     => true,
                'status'      => 200,
                'channel'     => $channel,
                'masked'      => $parsed['masked'],
                'expires_in'  => self::OTP_TTL_SECONDS,
                'cooldown'    => self::RESEND_COOLDOWN_SECONDS,
                'message'     => "If an eligible citizen account matches {$parsed['masked']}, a 6-digit verification code has been sent.",
            ];
        }

        // Generate cryptographically secure 6-digit OTP and invalidate prior unused codes
        $otp = str_pad((string)random_int(0, 999999), 6, '0', STR_PAD_LEFT);
        $codeHash = password_hash($otp, PASSWORD_DEFAULT);
        $expiresAt = date('Y-m-d H:i:s', time() + self::OTP_TTL_SECONDS);
        $resendAfter = date('Y-m-d H:i:s', time() + self::RESEND_COOLDOWN_SECONDS);

        $this->pdo->prepare("
            UPDATE otp_codes SET used_at = ?
            WHERE identifier_hash = ? AND purpose = 'citizen_login' AND used_at IS NULL
        ")->execute([$nowStr, $idHash]);

        $this->pdo->prepare("
            INSERT INTO otp_codes (
                identifier_hash, channel, purpose, code_hash, attempts, max_attempts,
                resend_after, expires_at, ip_address, created_at
            ) VALUES (?, ?, 'citizen_login', ?, 0, ?, ?, ?, ?, ?)
        ")->execute([
            $idHash,
            $channel,
            $codeHash,
            self::MAX_ATTEMPTS,
            $resendAfter,
            $expiresAt,
            $clientIp,
            $nowStr,
        ]);
        $otpId = (int)$this->pdo->lastInsertId();

        // Dispatch via real Email/SMS provider
        $delivery = $this->dispatchOtp($channel, $parsed['normalized'], $otp, $user['name']);
        if (!$delivery['sent']) {
            // Invalidate record so un-delivered OTP cannot linger active
            $this->pdo->prepare("UPDATE otp_codes SET used_at = ? WHERE id = ?")->execute([$nowStr, $otpId]);
            return [
                'success' => false,
                'status'  => 502,
                'error'   => $delivery['error'] ?: 'Failed to deliver verification OTP. Please check email/SMS provider settings.',
            ];
        }

        return [
            'success'    => true,
            'status'     => 200,
            'channel'    => $channel,
            'masked'     => $parsed['masked'],
            'expires_in' => self::OTP_TTL_SECONDS,
            'cooldown'   => self::RESEND_COOLDOWN_SECONDS,
            'message'    => "If an eligible citizen account matches {$parsed['masked']}, a 6-digit verification code has been sent.",
        ];
    }

    /**
     * Verify 6-digit OTP and authenticate Citizen user
     */
    public function verifyCitizenLoginOtp(string $rawIdentifier, string $otpCode, string $clientIp = '127.0.0.1'): array {
        $parsed = $this->parseIdentifier($rawIdentifier);
        if (!$parsed['valid']) {
            return ['success' => false, 'status' => 400, 'error' => $parsed['error']];
        }

        $cleanCode = preg_replace('/\s+/', '', $otpCode);
        if (!preg_match('/^\d{6}$/', $cleanCode)) {
            return ['success' => false, 'status' => 400, 'error' => 'Please enter the complete 6-digit numeric verification code.'];
        }

        $idHash = $this->hashIdentifier($parsed['normalized']);
        $nowStr = date('Y-m-d H:i:s');

        $stmt = $this->pdo->prepare("
            SELECT * FROM otp_codes
            WHERE identifier_hash = ? AND purpose = 'citizen_login' AND used_at IS NULL
            ORDER BY id DESC LIMIT 1
        ");
        $stmt->execute([$idHash]);
        $record = $stmt->fetch();

        if (!$record) {
            return ['success' => false, 'status' => 401, 'error' => 'Invalid or already used verification code. Request a new OTP.'];
        }

        if ($record['expires_at'] < $nowStr) {
            $this->pdo->prepare("UPDATE otp_codes SET used_at = ? WHERE id = ?")->execute([$nowStr, $record['id']]);
            return ['success' => false, 'status' => 401, 'error' => 'This verification code has expired. Please request a new OTP.'];
        }

        if ((int)$record['attempts'] >= (int)$record['max_attempts']) {
            $this->pdo->prepare("UPDATE otp_codes SET used_at = ? WHERE id = ?")->execute([$nowStr, $record['id']]);
            return ['success' => false, 'status' => 429, 'error' => 'Maximum verification attempts exceeded. Please request a new OTP.'];
        }

        if (!password_verify($cleanCode, $record['code_hash'])) {
            $newAttempts = (int)$record['attempts'] + 1;
            $remaining = max(0, (int)$record['max_attempts'] - $newAttempts);
            if ($remaining === 0) {
                $this->pdo->prepare("UPDATE otp_codes SET attempts = ?, used_at = ? WHERE id = ?")
                    ->execute([$newAttempts, $nowStr, $record['id']]);
                return ['success' => false, 'status' => 429, 'error' => 'Incorrect OTP. Maximum attempts reached; please request a new OTP.'];
            }
            $this->pdo->prepare("UPDATE otp_codes SET attempts = ? WHERE id = ?")
                ->execute([$newAttempts, $record['id']]);
            return ['success' => false, 'status' => 401, 'error' => "Incorrect OTP. {$remaining} attempt(s) remaining."];
        }

        // Single-use invalidation + authenticate Citizen
        $this->pdo->prepare("UPDATE otp_codes SET attempts = attempts + 1, used_at = ? WHERE id = ?")
            ->execute([$nowStr, $record['id']]);

        $user = $this->findCitizenByParsedIdentifier($parsed);
        if (!$user) {
            return ['success' => false, 'status' => 401, 'error' => 'Verification failed for this account.'];
        }

        $this->pdo->prepare("UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?")->execute([$user['id']]);
        $this->pdo->prepare("INSERT INTO user_sessions (user_id, action, ip_address) VALUES (?, 'LOGIN_OTP', ?)")
            ->execute([$user['id'], $clientIp]);

        $sessionUser = [
            'id'         => (int)$user['id'],
            'name'       => $user['name'],
            'email'      => $user['email'],
            'username'   => $user['username'] ?? '',
            'role'       => 'citizen',
            'department' => $user['department'] ?? 'Registered Citizen',
            'phone'      => $user['phone'] ?? '',
            'location'   => $user['location'] ?? '',
            'avatar'     => strtoupper(substr($user['name'], 0, 1)),
        ];

        return [
            'success' => true,
            'status'  => 200,
            'user'    => $sessionUser,
        ];
    }

    private function findCitizenByParsedIdentifier(array $parsed): ?array {
        if ($parsed['channel'] === 'email') {
            $stmt = $this->pdo->prepare("SELECT * FROM users WHERE LOWER(email) = ? LIMIT 1");
            $stmt->execute([$parsed['normalized']]);
            $row = $stmt->fetch();
        } else {
            $digits10 = $parsed['digits10'] ?? '';
            $rows = $this->pdo->query("SELECT * FROM users WHERE phone IS NOT NULL AND phone != ''")->fetchAll();
            $row = null;
            foreach ($rows as $cand) {
                $candDigits = preg_replace('/\D+/', '', (string)$cand['phone']);
                if ($candDigits !== '' && substr($candDigits, -10) === $digits10) {
                    $row = $cand;
                    break;
                }
            }
        }

        if (!$row) {
            return null;
        }
        $role = strtolower(trim((string)($row['role'] ?? 'citizen')));
        if ($role === 'user') {
            $role = 'citizen';
        }
        if ($role !== 'citizen' || ($row['account_status'] ?? 'active') !== 'active') {
            return null;
        }
        return $row;
    }

    private function setting(string $dbKey, string $envKey): string {
        $envVal = getenv($envKey);
        if (is_string($envVal) && trim($envVal) !== '') {
            return trim($envVal);
        }
        return trim(getAppSetting($this->pdo, $dbKey, $envKey));
    }

    private function dispatchOtp(string $channel, string $recipient, string $otp, string $name): array {
        if ($this->customTransport !== null) {
            return call_user_func($this->customTransport, $channel, $recipient, $otp, $name);
        }

        if ($channel === 'email') {
            return $this->sendEmailOtp($recipient, $otp, $name);
        }
        return $this->sendSmsOtp($recipient, $otp);
    }

    private function sendEmailOtp(string $toEmail, string $otp, string $name): array {
        $subject = 'Your FraudGuard Citizen Portal Verification Code';
        $plainBody = "Hello {$name},\n\nYour FraudGuard one-time verification code is: {$otp}\n\nThis code expires in 5 minutes and can only be used once. Never share this code with anyone.\n\n- FraudGuard Citizen Security Portal";
        $htmlBody = "<div style='font-family:Inter,Arial,sans-serif;max-width:520px;margin:0 auto;padding:24px;background:#091724;color:#e2e8f0;border-radius:12px;'>"
            . "<h2 style='color:#34d399;margin:0 0 12px;'>FraudGuard Verification Code</h2>"
            . "<p style='margin:0 0 16px;color:#cbd5e1;'>Hello " . htmlspecialchars($name, ENT_QUOTES, 'UTF-8') . ",</p>"
            . "<p style='margin:0 0 16px;color:#cbd5e1;'>Use the 6-digit security code below to sign in to your Citizen Portal:</p>"
            . "<div style='font-size:32px;letter-spacing:10px;font-weight:800;color:#ffffff;background:#0f2638;padding:16px 20px;border-radius:8px;text-align:center;border:1px solid #1e4055;'>{$otp}</div>"
            . "<p style='margin:16px 0 0;font-size:13px;color:#94a3b8;'>Expires in 5 minutes &bull; Valid for a single login &bull; FraudGuard will never call or ask for your OTP.</p>"
            . "</div>";

        $resendKey = $this->setting('resend_api_key', 'RESEND_API_KEY');
        if ($resendKey !== '') {
            $from = $this->setting('otp_from_email', 'OTP_FROM_EMAIL') ?: 'FraudGuard Security <onboarding@resend.dev>';
            $resp = httpRequest(
                'https://api.resend.com/emails',
                'POST',
                [
                    'Authorization: Bearer ' . $resendKey,
                    'Content-Type: application/json',
                ],
                json_encode([
                    'from'    => $from,
                    'to'      => [$toEmail],
                    'subject' => $subject,
                    'html'    => $htmlBody,
                    'text'    => $plainBody,
                ])
            );
            if ($resp['status'] >= 200 && $resp['status'] < 300) {
                return ['sent' => true];
            }
            $errJson = json_decode($resp['body'], true);
            return ['sent' => false, 'error' => 'Email provider error: ' . ($errJson['message'] ?? ('HTTP ' . $resp['status']))];
        }

        // Pure PHP SMTP (TLS/STARTTLS) fallback
        $host = $this->setting('smtp_host', 'SMTP_HOST');
        $port = (int)($this->setting('smtp_port', 'SMTP_PORT') ?: 587);
        $user = $this->setting('smtp_user', 'SMTP_USER');
        $pass = $this->setting('smtp_pass', 'SMTP_PASS');
        $from = $this->setting('smtp_from_email', 'SMTP_FROM_EMAIL') ?: $user;

        return $this->sendViaRawSmtp($host, $port, $user, $pass, $from, $toEmail, $subject, $htmlBody);
    }

    private function sendViaRawSmtp(string $host, int $port, string $user, string $pass, string $from, string $to, string $subject, string $htmlBody): array {
        $scheme = ($port === 465) ? 'ssl://' : 'tcp://';
        $errno = 0;
        $errstr = '';
        $fp = @stream_socket_client($scheme . $host . ':' . $port, $errno, $errstr, 15);
        if (!$fp) {
            return ['sent' => false, 'error' => "SMTP connection failed: {$errstr} ({$errno})"];
        }
        stream_set_timeout($fp, 15);

        $readResp = function () use ($fp): string {
            $out = '';
            while (($line = fgets($fp, 515)) !== false) {
                $out .= $line;
                if (isset($line[3]) && $line[3] === ' ') {
                    break;
                }
            }
            return $out;
        };
        $cmd = function (string $c, string $expectPrefix) use ($fp, $readResp): ?string {
            fwrite($fp, $c . "\r\n");
            $r = $readResp();
            return str_starts_with(trim($r), $expectPrefix) ? null : trim($r);
        };

        $greet = $readResp();
        if (!str_starts_with(trim($greet), '220')) {
            fclose($fp);
            return ['sent' => false, 'error' => 'SMTP greeting failed: ' . trim($greet)];
        }
        if ($err = $cmd('EHLO fraudguard.local', '250')) {
            fclose($fp);
            return ['sent' => false, 'error' => "SMTP EHLO failed: {$err}"];
        }

        if ($port !== 465) {
            if ($err = $cmd('STARTTLS', '220')) {
                fclose($fp);
                return ['sent' => false, 'error' => "SMTP STARTTLS failed: {$err}"];
            }
            if (!@stream_socket_enable_crypto($fp, true, STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT)) {
                fclose($fp);
                return ['sent' => false, 'error' => 'SMTP TLS negotiation failed.'];
            }
            if ($err = $cmd('EHLO fraudguard.local', '250')) {
                fclose($fp);
                return ['sent' => false, 'error' => "SMTP post-TLS EHLO failed: {$err}"];
            }
        }

        if ($err = $cmd('AUTH LOGIN', '334')) {
            fclose($fp);
            return ['sent' => false, 'error' => "SMTP AUTH failed: {$err}"];
        }
        if ($err = $cmd(base64_encode($user), '334')) {
            fclose($fp);
            return ['sent' => false, 'error' => "SMTP username rejected: {$err}"];
        }
        if ($err = $cmd(base64_encode($pass), '235')) {
            fclose($fp);
            return ['sent' => false, 'error' => "SMTP password rejected: {$err}"];
        }
        if ($err = $cmd("MAIL FROM:<{$from}>", '250')) {
            fclose($fp);
            return ['sent' => false, 'error' => "SMTP MAIL FROM failed: {$err}"];
        }
        if ($err = $cmd("RCPT TO:<{$to}>", '250')) {
            fclose($fp);
            return ['sent' => false, 'error' => "SMTP RCPT TO failed: {$err}"];
        }
        if ($err = $cmd('DATA', '354')) {
            fclose($fp);
            return ['sent' => false, 'error' => "SMTP DATA failed: {$err}"];
        }

        $headers = [
            "From: FraudGuard Security <{$from}>",
            "To: <{$to}>",
            "Subject: =?UTF-8?B?" . base64_encode($subject) . "?=",
            'MIME-Version: 1.0',
            'Content-Type: text/html; charset=UTF-8',
        ];
        $message = implode("\r\n", $headers) . "\r\n\r\n" . str_replace("\n.", "\n..", $htmlBody) . "\r\n.";
        if ($err = $cmd($message, '250')) {
            fclose($fp);
            return ['sent' => false, 'error' => "SMTP message send failed: {$err}"];
        }
        fwrite($fp, "QUIT\r\n");
        fclose($fp);
        return ['sent' => true];
    }

    private function sendSmsOtp(string $toPhone, string $otp): array {
        $text = "FraudGuard Verification Code: {$otp}. Valid for 5 minutes. Do not share this OTP with anyone.";

        $twilioSid = $this->setting('twilio_account_sid', 'TWILIO_ACCOUNT_SID');
        $twilioToken = $this->setting('twilio_auth_token', 'TWILIO_AUTH_TOKEN');
        $twilioFrom = $this->setting('twilio_from_number', 'TWILIO_FROM_NUMBER');
        if ($twilioSid !== '' && $twilioToken !== '' && $twilioFrom !== '') {
            $url = "https://api.twilio.com/2010-04-01/Accounts/" . rawurlencode($twilioSid) . "/Messages.json";
            $resp = httpRequest(
                $url,
                'POST',
                [
                    'Authorization: Basic ' . base64_encode("{$twilioSid}:{$twilioToken}"),
                    'Content-Type: application/x-www-form-urlencoded',
                ],
                http_build_query([
                    'From' => $twilioFrom,
                    'To'   => $toPhone,
                    'Body' => $text,
                ])
            );
            if ($resp['status'] >= 200 && $resp['status'] < 300) {
                return ['sent' => true];
            }
            $errJson = json_decode($resp['body'], true);
            return ['sent' => false, 'error' => 'Twilio SMS error: ' . ($errJson['message'] ?? ('HTTP ' . $resp['status']))];
        }

        $fast2SmsKey = $this->setting('fast2sms_api_key', 'FAST2SMS_API_KEY');
        if ($fast2SmsKey !== '') {
            $digits10 = substr(preg_replace('/\D+/', '', $toPhone), -10);
            $resp = httpRequest(
                'https://www.fast2sms.com/dev/bulkV2',
                'POST',
                [
                    'authorization: ' . $fast2SmsKey,
                    'Content-Type: application/json',
                ],
                json_encode([
                    'route'            => 'otp',
                    'variables_values' => $otp,
                    'numbers'          => $digits10,
                ])
            );
            $json = json_decode($resp['body'], true);
            if ($resp['status'] >= 200 && $resp['status'] < 300 && !empty($json['return'])) {
                return ['sent' => true];
            }
            return ['sent' => false, 'error' => 'Fast2SMS error: ' . ($json['message'][0] ?? ('HTTP ' . $resp['status']))];
        }

        return ['sent' => false, 'error' => 'No SMS provider configured.'];
    }
}
