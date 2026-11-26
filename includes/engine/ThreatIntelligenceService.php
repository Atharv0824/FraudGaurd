<?php
namespace FraudGuard\Engine;

use PDO;

/**
 * Threat Intelligence Service
 * - Queries and updates local fraud_indicators & indicator_reports database
 * - Queries external URL reputation APIs (VirusTotal v3 & Google Safe Browsing v4) with caching & timeouts
 * - Stores sensitive API keys encrypted in app_settings
 */
class ThreatIntelligenceService
{
    private PDO $pdo;

    public function __construct(PDO $pdo)
    {
        $this->pdo = $pdo;
    }

    /**
     * Retrieve a setting from app_settings (transparently decrypting) or environment fallback.
     */
    public function getSetting(string $key, string $envFallback = ''): string
    {
        $stmt = $this->pdo->prepare("SELECT setting_value FROM app_settings WHERE setting_key = ? LIMIT 1");
        $stmt->execute([$key]);
        $row = $stmt->fetch();
        if ($row && trim((string)$row['setting_value']) !== '') {
            $val = function_exists('fg_decrypt') ? fg_decrypt($row['setting_value']) : trim($row['setting_value']);
            if ($val !== '') {
                return $val;
            }
        }
        if ($envFallback !== '') {
            $envVal = getenv($envFallback);
            if ($envVal !== false && trim($envVal) !== '') {
                return trim($envVal);
            }
        }
        return '';
    }

    /**
     * Save a setting (encrypting secret keys when requested).
     */
    public function setSetting(string $key, string $value, bool $encrypt = false): void
    {
        $val = trim($value);
        if ($val !== '' && $encrypt && function_exists('fg_encrypt')) {
            $val = fg_encrypt($val);
        }
        $exists = $this->pdo->prepare("SELECT setting_key FROM app_settings WHERE setting_key = ? LIMIT 1");
        $exists->execute([$key]);
        if ($exists->fetch()) {
            $this->pdo->prepare("UPDATE app_settings SET setting_value = ?, updated_at = CURRENT_TIMESTAMP WHERE setting_key = ?")
                ->execute([$val, $key]);
        } else {
            $this->pdo->prepare("INSERT INTO app_settings (setting_key, setting_value) VALUES (?, ?)")
                ->execute([$key, $val]);
        }
    }

    /**
     * Normalize an indicator value by type for consistent lookup.
     */
    public static function normalizeIndicator(string $type, string $value): string
    {
        $value = trim($value);
        return match ($type) {
            'phone' => self::normalizePhoneBasic($value),
            'upi'   => strtolower($value),
            'url'   => self::normalizeUrlHostOrPath($value),
            'email_domain' => strtolower(ltrim($value, '@')),
            'email_address' => strtolower($value),
            default => strtolower($value),
        };
    }

    private static function normalizePhoneBasic(string $phone): string
    {
        $digits = preg_replace('/[^0-9+]/', '', $phone);
        if (str_starts_with($digits, '00')) {
            $digits = '+' . substr($digits, 2);
        }
        if (!str_starts_with($digits, '+')) {
            $onlyDigits = preg_replace('/\D/', '', $digits);
            if (strlen($onlyDigits) === 10 && preg_match('/^[6-9]/', $onlyDigits)) {
                return '+91' . $onlyDigits;
            }
            if (strlen($onlyDigits) === 12 && str_starts_with($onlyDigits, '91')) {
                return '+' . $onlyDigits;
            }
            return $onlyDigits;
        }
        return $digits;
    }

    private static function normalizeUrlHostOrPath(string $url): string
    {
        $parts = @parse_url(strtolower(trim($url)));
        if (is_array($parts) && !empty($parts['host'])) {
            $host = preg_replace('/^www\./', '', $parts['host']);
            return $host;
        }
        return strtolower(preg_replace('/^www\./', '', trim($url)));
    }

    /**
     * Look up an indicator in fraud_indicators + recent reports (privacy-safe: omits reporter PII).
     */
    public function lookupIndicator(string $type, string $normalizedValue): array
    {
        $stmt = $this->pdo->prepare("SELECT * FROM fraud_indicators WHERE indicator_type = ? AND normalized_value = ? LIMIT 1");
        $stmt->execute([$type, $normalizedValue]);
        $row = $stmt->fetch();

        if (!$row) {
            return [
                'found'               => false,
                'status_label'        => 'no_reports',
                'verification_status' => 'unverified',
                'total_reports'       => 0,
                'verified_reports'    => 0,
                'pending_reports'     => 0,
                'disputed_reports'    => 0,
                'categories'          => [],
                'last_reported_at'    => null,
                'risk_notes'          => null,
                'recent_reports'      => [],
            ];
        }

        $repStmt = $this->pdo->prepare("
            SELECT category, description, evidence_text, status, created_at
            FROM indicator_reports
            WHERE indicator_id = ?
            ORDER BY created_at DESC
            LIMIT 10
        ");
        $repStmt->execute([$row['id']]);
        $reports = $repStmt->fetchAll();

        $categories = [];
        foreach ($reports as $rep) {
            if (!empty($rep['category'])) {
                $categories[$rep['category']] = ($categories[$rep['category']] ?? 0) + 1;
            }
        }
        if (!empty($row['primary_category']) && empty($categories[$row['primary_category']])) {
            $categories[$row['primary_category']] = 1;
        }

        $statusLabel = 'previously_reported';
        if ((int)$row['verified_reports'] > 0 || $row['verification_status'] === 'verified') {
            $statusLabel = 'admin_verified';
        } elseif ($row['verification_status'] === 'disputed') {
            $statusLabel = 'disputed';
        } elseif ((int)$row['total_reports'] >= 2) {
            $statusLabel = 'multiple_complaints';
        }

        return [
            'found'               => true,
            'id'                  => (int)$row['id'],
            'status_label'        => $statusLabel,
            'verification_status' => $row['verification_status'],
            'total_reports'       => (int)$row['total_reports'],
            'verified_reports'    => (int)$row['verified_reports'],
            'pending_reports'     => (int)$row['pending_reports'],
            'disputed_reports'    => (int)$row['disputed_reports'],
            'categories'          => $categories,
            'primary_category'    => $row['primary_category'],
            'last_reported_at'    => $row['last_reported_at'],
            'risk_notes'          => $row['risk_notes'],
            'recent_reports'      => $reports,
        ];
    }

    /**
     * Also search existing `incidents.suspect_details` for mentions of an identifier.
     */
    public function searchIncidentMentions(string $needle): array
    {
        if (strlen(trim($needle)) < 5) {
            return [];
        }
        $stmt = $this->pdo->prepare("
            SELECT reference_id, title, category, severity, status, created_at
            FROM incidents
            WHERE suspect_details LIKE ? OR description LIKE ?
            ORDER BY created_at DESC
            LIMIT 5
        ");
        $like = '%' . $needle . '%';
        $stmt->execute([$like, $like]);
        return $stmt->fetchAll();
    }

    /**
     * Submit a new user complaint into fraud_indicators + indicator_reports (never auto-verifies!).
     */
    public function submitIndicatorReport(
        string $type,
        string $rawValue,
        string $normalizedValue,
        string $category,
        string $description,
        string $evidenceText = '',
        ?int $userId = null,
        string $ip = '127.0.0.1'
    ): array {
        $now = date('Y-m-d H:i:s');
        $this->pdo->beginTransaction();
        try {
            $stmt = $this->pdo->prepare("SELECT * FROM fraud_indicators WHERE indicator_type = ? AND normalized_value = ? LIMIT 1");
            $stmt->execute([$type, $normalizedValue]);
            $existing = $stmt->fetch();

            if ($existing) {
                $indicatorId = (int)$existing['id'];
                $newTotal = (int)$existing['total_reports'] + 1;
                $newPending = (int)$existing['pending_reports'] + 1;
                $newStatus = $existing['verification_status'] === 'verified' ? 'verified' : 'pending';
                $this->pdo->prepare("
                    UPDATE fraud_indicators
                    SET total_reports = ?, pending_reports = ?, verification_status = ?, last_reported_at = ?, updated_at = CURRENT_TIMESTAMP
                    WHERE id = ?
                ")->execute([$newTotal, $newPending, $newStatus, $now, $indicatorId]);
            } else {
                $this->pdo->prepare("
                    INSERT INTO fraud_indicators (
                        indicator_type, indicator_value, normalized_value,
                        total_reports, verified_reports, pending_reports, disputed_reports,
                        verification_status, primary_category, last_reported_at, created_at, updated_at
                    ) VALUES (?, ?, ?, 1, 0, 1, 0, 'pending', ?, ?, ?, ?)
                ")->execute([$type, $rawValue, $normalizedValue, $category, $now, $now, $now]);
                $indicatorId = (int)$this->pdo->lastInsertId();
            }

            $this->pdo->prepare("
                INSERT INTO indicator_reports (
                    indicator_id, reporter_user_id, reporter_ip, category, description, evidence_text, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)
            ")->execute([$indicatorId, $userId, $ip, $category, $description, $evidenceText, $now]);

            $reportId = (int)$this->pdo->lastInsertId();
            $this->pdo->commit();

            return [
                'indicator_id' => $indicatorId,
                'report_id'    => $reportId,
                'status'       => 'pending',
            ];
        } catch (\Throwable $e) {
            $this->pdo->rollBack();
            throw $e;
        }
    }

    /**
     * Query VirusTotal v3 & Google Safe Browsing v4 for a URL, with caching & honest error reporting.
     */
    public function checkUrlExternalReputation(string $url): array
    {
        $results = [
            'virustotal'    => $this->checkVirusTotal($url),
            'safe_browsing' => $this->checkGoogleSafeBrowsing($url),
        ];

        $anyMalicious = ($results['virustotal']['malicious'] ?? false) || ($results['safe_browsing']['malicious'] ?? false);
        $anySuspicious = ($results['virustotal']['suspicious'] ?? false);
        $anyConfigured = ($results['virustotal']['configured'] ?? false) || ($results['safe_browsing']['configured'] ?? false);

        if (!$anyConfigured) {
            $summary = 'not_configured';
        } elseif ($anyMalicious) {
            $summary = 'malicious_flagged';
        } elseif ($anySuspicious) {
            $summary = 'suspicious_flagged';
        } elseif (($results['virustotal']['status'] ?? '') === 'unavailable' && ($results['safe_browsing']['status'] ?? '') === 'unavailable') {
            $summary = 'service_unavailable';
        } else {
            $summary = 'checked_clean_or_partial';
        }

        return [
            'summary'   => $summary,
            'providers' => $results,
        ];
    }

    private function getCachedReputation(string $cacheKey): ?array
    {
        $stmt = $this->pdo->prepare("SELECT response_json, expires_at FROM api_reputation_cache WHERE cache_key = ? LIMIT 1");
        $stmt->execute([$cacheKey]);
        $row = $stmt->fetch();
        if ($row && (int)$row['expires_at'] > time()) {
            $decoded = json_decode($row['response_json'], true);
            if (is_array($decoded)) {
                $decoded['cached'] = true;
                return $decoded;
            }
        }
        return null;
    }

    private function saveCachedReputation(string $cacheKey, string $provider, array $data, int $ttlSeconds = 1800): void
    {
        $exp = time() + $ttlSeconds;
        $json = json_encode($data);
        $stmt = $this->pdo->prepare("SELECT cache_key FROM api_reputation_cache WHERE cache_key = ? LIMIT 1");
        $stmt->execute([$cacheKey]);
        if ($stmt->fetch()) {
            $this->pdo->prepare("UPDATE api_reputation_cache SET response_json = ?, expires_at = ? WHERE cache_key = ?")
                ->execute([$json, $exp, $cacheKey]);
        } else {
            $this->pdo->prepare("INSERT INTO api_reputation_cache (cache_key, provider, response_json, expires_at) VALUES (?, ?, ?, ?)")
                ->execute([$cacheKey, $provider, $json, $exp]);
        }
    }

    private function checkVirusTotal(string $url): array
    {
        $apiKey = $this->getSetting('virustotal_api_key', 'VIRUSTOTAL_API_KEY');
        if ($apiKey === '') {
            return [
                'provider'   => 'VirusTotal v3',
                'configured' => false,
                'status'     => 'not_configured',
                'malicious'  => false,
                'suspicious' => false,
                'message'    => 'VirusTotal API key not configured. Local heuristic checks ran instead.',
            ];
        }

        $cacheKey = 'vt_' . sha1($url);
        if ($cached = $this->getCachedReputation($cacheKey)) {
            return $cached;
        }

        $urlId = rtrim(strtr(base64_encode($url), '+/', '-_'), '=');
        $resp = $this->httpJson("https://www.virustotal.com/api/v3/urls/{$urlId}", 'GET', [
            'x-apikey: ' . $apiKey,
            'Accept: application/json',
        ]);

        // If URL not yet in VT database (404), submit for scan
        if ($resp['status'] === 404) {
            $submitResp = $this->httpForm('https://www.virustotal.com/api/v3/urls', [
                'x-apikey: ' . $apiKey,
            ], ['url' => $url]);
            if ($submitResp['status'] === 200) {
                $out = [
                    'provider'   => 'VirusTotal v3',
                    'configured' => true,
                    'status'     => 'submitted_pending',
                    'malicious'  => false,
                    'suspicious' => false,
                    'message'    => 'URL submitted to VirusTotal for analysis; check again shortly for engine verdicts.',
                ];
                $this->saveCachedReputation($cacheKey, 'virustotal', $out, 120);
                return $out;
            }
        }

        if ($resp['status'] === 429) {
            return [
                'provider'   => 'VirusTotal v3',
                'configured' => true,
                'status'     => 'rate_limited',
                'malicious'  => false,
                'suspicious' => false,
                'message'    => 'VirusTotal API rate limit reached (HTTP 429). Retry after a minute.',
            ];
        }

        if ($resp['status'] !== 200 || empty($resp['body'])) {
            return [
                'provider'   => 'VirusTotal v3',
                'configured' => true,
                'status'     => 'unavailable',
                'malicious'  => false,
                'suspicious' => false,
                'message'    => 'VirusTotal API unavailable (' . ($resp['error'] ?: 'HTTP ' . $resp['status']) . ').',
            ];
        }

        $data = json_decode($resp['body'], true);
        $stats = $data['data']['attributes']['last_analysis_stats'] ?? [];
        $mal = (int)($stats['malicious'] ?? 0);
        $susp = (int)($stats['suspicious'] ?? 0);
        $harmless = (int)($stats['harmless'] ?? 0);
        $undetected = (int)($stats['undetected'] ?? 0);

        $out = [
            'provider'   => 'VirusTotal v3',
            'configured' => true,
            'status'     => 'checked',
            'malicious'  => $mal > 0,
            'suspicious' => $susp > 0,
            'stats'      => [
                'malicious'  => $mal,
                'suspicious' => $susp,
                'harmless'   => $harmless,
                'undetected' => $undetected,
            ],
            'message'    => $mal > 0
                ? "Flagged as malicious by {$mal} VirusTotal security engine(s)."
                : ($susp > 0 ? "Flagged as suspicious by {$susp} VirusTotal engine(s)." : "No detections across {$harmless} harmless / {$undetected} undetected engines."),
        ];
        $this->saveCachedReputation($cacheKey, 'virustotal', $out, 1800);
        return $out;
    }

    private function checkGoogleSafeBrowsing(string $url): array
    {
        $apiKey = $this->getSetting('safe_browsing_api_key', 'GOOGLE_SAFE_BROWSING_API_KEY');
        if ($apiKey === '') {
            return [
                'provider'   => 'Google Safe Browsing v4',
                'configured' => false,
                'status'     => 'not_configured',
                'malicious'  => false,
                'message'    => 'Google Safe Browsing API key not configured. Local URL checks ran instead.',
            ];
        }

        $cacheKey = 'gsb_' . sha1($url);
        if ($cached = $this->getCachedReputation($cacheKey)) {
            return $cached;
        }

        $endpoint = 'https://safebrowsing.googleapis.com/v4/threatMatches:find?key=' . urlencode($apiKey);
        $payload = json_encode([
            'client'     => ['clientId' => 'fraudguard-sentinel', 'clientVersion' => '2.0.0'],
            'threatInfo' => [
                'threatTypes'      => ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
                'platformTypes'    => ['ANY_PLATFORM'],
                'threatEntryTypes' => ['URL'],
                'threatEntries'    => [['url' => $url]],
            ],
        ]);

        $resp = $this->httpJson($endpoint, 'POST', ['Content-Type: application/json'], $payload);
        if ($resp['status'] === 429) {
            return [
                'provider'   => 'Google Safe Browsing v4',
                'configured' => true,
                'status'     => 'rate_limited',
                'malicious'  => false,
                'message'    => 'Google Safe Browsing rate limit reached.',
            ];
        }
        if ($resp['status'] !== 200) {
            return [
                'provider'   => 'Google Safe Browsing v4',
                'configured' => true,
                'status'     => 'unavailable',
                'malicious'  => false,
                'message'    => 'Google Safe Browsing API unavailable (' . ($resp['error'] ?: 'HTTP ' . $resp['status']) . ').',
            ];
        }

        $data = json_decode($resp['body'], true);
        $matches = $data['matches'] ?? [];
        $threatTypes = array_values(array_unique(array_map(fn($m) => $m['threatType'] ?? 'THREAT', $matches)));

        $out = [
            'provider'     => 'Google Safe Browsing v4',
            'configured'   => true,
            'status'       => 'checked',
            'malicious'    => count($matches) > 0,
            'threat_types' => $threatTypes,
            'message'      => count($matches) > 0
                ? 'Google Safe Browsing threat match: ' . implode(', ', $threatTypes)
                : 'No active Google Safe Browsing threat match.',
        ];
        $this->saveCachedReputation($cacheKey, 'safe_browsing', $out, 1800);
        return $out;
    }

    private function httpJson(string $url, string $method, array $headers, ?string $body = null): array
    {
        if (!function_exists('curl_init')) {
            return ['status' => 0, 'body' => '', 'error' => 'cURL extension unavailable'];
        }
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CUSTOMREQUEST  => $method,
            CURLOPT_HTTPHEADER     => $headers,
            CURLOPT_TIMEOUT        => 8,
            CURLOPT_CONNECTTIMEOUT => 4,
            CURLOPT_SSL_VERIFYPEER => true,
        ]);
        if ($body !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
        }
        $resp = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $err  = curl_error($ch);
        curl_close($ch);
        return ['status' => $code, 'body' => $resp !== false ? $resp : '', 'error' => $err];
    }

    private function httpForm(string $url, array $headers, array $fields): array
    {
        return $this->httpJson($url, 'POST', array_merge($headers, ['Content-Type: application/x-www-form-urlencoded']), http_build_query($fields));
    }
}
