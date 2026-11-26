<?php
namespace FraudGuard\Engine;

use PDO;

/**
 * Fraudulent Phone Number Investigation Analyzer
 * - Validates & normalizes Indian (+91) and international E.164 numbers
 *   (uses giggsey/libphonenumber-for-php if installed, otherwise built-in parser)
 * - Checks FraudGuard fraud_indicators + indicator_reports + incidents mentions
 * - Never fabricates caller identity or owner information
 * - Distinguishes: no_reports, previously_reported, multiple_complaints, admin_verified, disputed, insufficient_information
 */
class PhoneAnalyzer
{
    private PDO $pdo;
    private ThreatIntelligenceService $intel;
    private RiskScoringService $scorer;

    private const COUNTRY_CODES = [
        '91'  => 'India (+91)',
        '1'   => 'United States / Canada (+1)',
        '44'  => 'United Kingdom (+44)',
        '971' => 'United Arab Emirates (+971)',
        '65'  => 'Singapore (+65)',
        '61'  => 'Australia (+61)',
        '86'  => 'China (+86)',
        '92'  => 'Pakistan (+92)',
        '880' => 'Bangladesh (+880)',
        '977' => 'Nepal (+977)',
    ];

    public function __construct(PDO $pdo, ThreatIntelligenceService $intel, RiskScoringService $scorer)
    {
        $this->pdo = $pdo;
        $this->intel = $intel;
        $this->scorer = $scorer;
    }

    public function analyze(string $rawInput, string $defaultRegion = 'IN'): array
    {
        $submitted = trim($rawInput);
        if ($submitted === '') {
            return $this->insufficientResult($submitted, 'Please enter a phone number to check.');
        }

        $parsed = $this->parseAndNormalize($submitted, $defaultRegion);
        if (!$parsed['valid']) {
            return $this->insufficientResult($submitted, $parsed['error']);
        }

        $e164 = $parsed['e164'];
        $evidence = [];

        $evidence[] = RiskScoringService::evidence(
            'phone_format_valid',
            'format_validation',
            'Info',
            'Valid Phone Format (' . $parsed['country_label'] . ')',
            "Normalized to E.164 format {$e164} ({$parsed['number_type']}). Note: Valid formatting does not indicate caller trustworthiness, and FraudGuard does not display unverified personal owner records.",
            0,
            'local_engine',
            $e164
        );

        // Official emergency / helpline check
        if ($parsed['is_official_helpline']) {
            $evidence[] = RiskScoringService::evidence(
                'phone_official_helpline',
                'official_reference',
                'Info',
                'Recognized Indian Helpline / Toll-Free Format',
                "Number '{$e164}' matches Indian national helpline / toll-free numbering ({$parsed['number_type']}). Always verify caller ID spoofing risks when receiving inbound calls.",
                0,
                'local_engine',
                $e164
            );
        } else {
            // Heuristic checks for brand-new / unreported scam callers
            $ccNum = ltrim((string)$parsed['country_code'], '+');
            $highScamForeignCcs = ['92', '855', '84', '95', '234', '880', '62'];
            if ($ccNum !== '91' && in_array($ccNum, $highScamForeignCcs, true)) {
                $evidence[] = RiskScoringService::evidence(
                    'phone_high_risk_foreign_cc',
                    'international_scam',
                    'High',
                    "High-Risk International Origin ({$parsed['country_label']})",
                    "Foreign prefix {$parsed['country_code']} is frequently abused in WhatsApp DP fraud, fake courier/customs, and 'Digital Arrest' scam calls targeting Indian users.",
                    42,
                    'local_engine',
                    $e164,
                    'phone_heuristics'
                );
            } elseif ($ccNum !== '91') {
                $evidence[] = RiskScoringService::evidence(
                    'phone_foreign_origin',
                    'international_scam',
                    'Medium',
                    "International Caller Origin ({$parsed['country_label']})",
                    "Call originates outside India ({$parsed['country_code']}). Indian banks, police, and government bodies never call from foreign numbers.",
                    32,
                    'local_engine',
                    $e164,
                    'phone_heuristics'
                );
            }

            $nat = (string)$parsed['national_digits'];
            if (preg_match('/^140\d{7}$/', $nat)) {
                $evidence[] = RiskScoringService::evidence(
                    'phone_telemarketer_140',
                    'spam_telemarketing',
                    'Medium',
                    'TRAI 140 Telemarketing / Bulk Spam Series',
                    "Prefix '140' is reserved for commercial telemarketers and frequently abused for unsolicited loan/KYC spam calls.",
                    30,
                    'local_engine',
                    $e164,
                    'phone_heuristics'
                );
            }
            if (preg_match('/(\d)\1{5,}/', $nat) || str_contains('98765432101234567890', $nat)) {
                $evidence[] = RiskScoringService::evidence(
                    'phone_synthetic_pattern',
                    'validation',
                    'Medium',
                    'Synthetic / Repeated Digit Pattern',
                    "Digits '{$nat}' follow a repetitive or sequential pattern often used in placeholder or spoofed caller IDs.",
                    30,
                    'local_engine',
                    $e164,
                    'phone_heuristics'
                );
            }
        }

        // Database lookup
        $dbLookup = $this->intel->lookupIndicator('phone', $e164);
        $localDigits = $parsed['national_digits'];
        $incidentMentions = $this->intel->searchIncidentMentions($localDigits);

        $dbStatus = 'no_reports';
        if ($dbLookup['found']) {
            $dbStatus = $dbLookup['status_label'];

            if ($dbStatus === 'admin_verified') {
                $evidence[] = RiskScoringService::evidence(
                    'phone_admin_verified',
                    $dbLookup['primary_category'] ?: 'fraud_indicator',
                    'Critical',
                    "Admin-Verified Fraud Reports ({$dbLookup['verified_reports']} verified / {$dbLookup['total_reports']} total)",
                    "This number has admin-verified fraud complaints in FraudGuard. " . ($dbLookup['risk_notes'] ?: ''),
                    85,
                    'community_db',
                    $e164
                );
            } elseif ($dbStatus === 'multiple_complaints') {
                $evidence[] = RiskScoringService::evidence(
                    'phone_multiple_complaints',
                    $dbLookup['primary_category'] ?: 'fraud_indicator',
                    'High',
                    "Multiple Fraud Complaints ({$dbLookup['total_reports']} reports, pending verification)",
                    "Multiple users have reported this phone number for suspicious activity. Reports are awaiting administrator verification.",
                    65,
                    'community_db',
                    $e164
                );
            } elseif ($dbStatus === 'disputed') {
                $evidence[] = RiskScoringService::evidence(
                    'phone_disputed',
                    'disputed',
                    'Low',
                    'Disputed Reports on Record',
                    "Previous complaints for this number were marked as disputed by an administrator ({$dbLookup['disputed_reports']} disputed).",
                    15,
                    'community_db',
                    $e164
                );
            } else {
                $evidence[] = RiskScoringService::evidence(
                    'phone_previously_reported',
                    $dbLookup['primary_category'] ?: 'fraud_indicator',
                    'Medium',
                    "Previously Reported ({$dbLookup['pending_reports']} pending review)",
                    "A complaint has been filed against this number and is currently pending admin verification.",
                    45,
                    'community_db',
                    $e164
                );
            }
        } elseif (!empty($incidentMentions)) {
            $dbStatus = 'previously_reported';
            $refs = implode(', ', array_column($incidentMentions, 'reference_id'));
            $evidence[] = RiskScoringService::evidence(
                'phone_incident_match',
                'fraud_indicator',
                'High',
                'Matched in Existing Incident Dockets',
                "This number appears in existing SOC fraud incident reports: {$refs}.",
                60,
                'community_db',
                $e164
            );
        } else {
            $evidence[] = RiskScoringService::evidence(
                'phone_no_reports',
                'database_lookup',
                'Info',
                'No Previous Reports Found in FraudGuard Database',
                'No complaints were found for this number in the FraudGuard database. Absence of reports does not guarantee the caller is legitimate — new scam numbers are rotated daily.',
                0,
                'community_db',
                $e164
            );
        }

        // Optional external phone reputation provider
        $extStatus = $this->checkOptionalPhoneReputation($e164);
        if (!empty($extStatus['flagged'])) {
            $evidence[] = RiskScoringService::evidence(
                'phone_ext_flagged',
                'fraud_indicator',
                'High',
                'External Phone Reputation Provider Flag',
                $extStatus['message'],
                45,
                'external_phone_api',
                $e164
            );
        }

        $hasHeuristics = false;
        foreach ($evidence as $ev) {
            if (($ev['weight'] ?? 0) > 0) {
                $hasHeuristics = true;
                break;
            }
        }

        $sufficient = $dbLookup['found'] || !empty($incidentMentions) || !empty($extStatus['flagged']) || $hasHeuristics;
        $scored = $this->scorer->score($evidence, $sufficient);

        if (!$sufficient) {
            if ($parsed['is_official_helpline']) {
                $scored['risk_level'] = 'Low';
                $scored['classification'] = 'verified_helpline';
            } else {
                // NEVER return a fake green "Low Risk / Safe" signal for unknown unreported phone numbers
                $scored['risk_level'] = 'Unverified';
                $scored['classification'] = 'unverified_no_reports';
            }
        }

        $recommended = match ($scored['risk_level']) {
            'Critical' => 'Do NOT engage, share OTP, install remote apps, or transfer funds. Block and report to 1930 / cybercrime.gov.in immediately.',
            'High'     => 'Strong fraud risk indicators detected. Do not share OTP/bank details and verify independently via official channels.',
            'Medium'   => 'Exercise caution. Unsolicited foreign/telemarketing callers claiming bank, police, or parcel authority are high risk.',
            'Unverified' => 'No prior reports exist in FraudGuard yet — this does NOT mean the number is safe. Scammers rotate new SIMs daily; never share OTP, UPI PIN, or install apps.',
            default => 'Recognized official helpline format. Still verify inbound caller spoofing if someone called you.',
        };

        $verdictLabel = $scored['risk_level'] === 'Unverified'
            ? 'Unverified (0 Prior Reports — Exercise Caution)'
            : "{$scored['risk_level']} Risk ({$scored['risk_score']}/100)";

        return [
            'detection_type'             => 'phone',
            'input_reference'            => $submitted,
            'normalized_number'          => $e164,
            'country_code'               => $parsed['country_code'],
            'country_label'              => $parsed['country_label'],
            'number_type'                => $parsed['number_type'],
            'database_status'            => $dbStatus,
            'community_report'           => $dbLookup,
            'incident_mentions'          => $incidentMentions,
            'risk_score'                 => $scored['risk_score'],
            'risk_level'                 => $scored['risk_level'],
            'classification'             => $scored['classification'],
            'findings'                   => array_map(fn($e) => $e['title'] . ': ' . $e['detail'], $scored['evidence']),
            'evidence'                   => $scored['evidence'],
            'external_reputation_status' => $extStatus,
            'recommended_action'         => $recommended,
            'summary'                    => "Phone {$e164} ({$parsed['country_label']}): {$verdictLabel}" . ($dbLookup['found'] ? " — {$dbLookup['total_reports']} report(s), {$dbLookup['verified_reports']} verified." : '.'),
            'disclaimer'                 => $scored['disclaimer'],
            'analyzed_at'                => date('Y-m-d H:i:s'),
        ];
    }

    public function parseAndNormalize(string $input, string $defaultRegion = 'IN'): array
    {
        // Use Google libphonenumber PHP port if installed via Composer
        if (class_exists('\libphonenumber\PhoneNumberUtil')) {
            try {
                $util = \libphonenumber\PhoneNumberUtil::getInstance();
                $proto = $util->parse($input, $defaultRegion);
                if ($util->isValidNumber($proto)) {
                    $e164 = $util->format($proto, \libphonenumber\PhoneNumberFormat::E164);
                    $cc = (string)$proto->getCountryCode();
                    $region = $util->getRegionCodeForNumber($proto) ?: $defaultRegion;
                    return [
                        'valid'                => true,
                        'e164'                 => $e164,
                        'country_code'         => '+' . $cc,
                        'country_label'        => self::COUNTRY_CODES[$cc] ?? "{$region} (+{$cc})",
                        'national_digits'      => (string)$proto->getNationalNumber(),
                        'number_type'          => 'Validated via libphonenumber',
                        'is_official_helpline' => false,
                    ];
                }
            } catch (\Throwable $e) {
                // Fall through to native Indian/E.164 rules
            }
        }

        $cleaned = preg_replace('/[\s\-\(\)\.]/', '', trim($input));
        if (str_starts_with($cleaned, '00')) {
            $cleaned = '+' . substr($cleaned, 2);
        }

        // Official Indian shortcodes / toll-free
        if (in_array($cleaned, ['1930', '112', '100', '1091', '14440'], true)) {
            return [
                'valid'                => true,
                'e164'                 => $cleaned,
                'country_code'         => '+91',
                'country_label'        => 'India (+91)',
                'national_digits'      => $cleaned,
                'number_type'          => 'Indian Official Emergency / Cyber Helpline Shortcode',
                'is_official_helpline' => true,
            ];
        }

        if (preg_match('/^(?:\+?91|0)?(1800\d{6,7}|1860\d{6,7})$/', $cleaned, $tf)) {
            return [
                'valid'                => true,
                'e164'                 => $tf[1],
                'country_code'         => '+91',
                'country_label'        => 'India (+91)',
                'national_digits'      => $tf[1],
                'number_type'          => 'Indian Toll-Free / Service Number',
                'is_official_helpline' => true,
            ];
        }

        // Indian mobile number: +91XXXXXXXXXX, 91XXXXXXXXXX, 0XXXXXXXXXX, or 10 digits starting 6-9
        if (preg_match('/^(?:\+91|91|0)?([6-9]\d{9})$/', $cleaned, $inMob)) {
            return [
                'valid'                => true,
                'e164'                 => '+91' . $inMob[1],
                'country_code'         => '+91',
                'country_label'        => 'India (+91)',
                'national_digits'      => $inMob[1],
                'number_type'          => 'Indian Mobile Number',
                'is_official_helpline' => false,
            ];
        }

        // Indian landline (STD + subscriber = 10 digits starting 1-5)
        if (preg_match('/^(?:\+91|91|0)?([1-5]\d{9})$/', $cleaned, $inLand)) {
            return [
                'valid'                => true,
                'e164'                 => '+91' . $inLand[1],
                'country_code'         => '+91',
                'country_label'        => 'India (+91)',
                'national_digits'      => $inLand[1],
                'number_type'          => 'Indian Landline / STD Number',
                'is_official_helpline' => false,
            ];
        }

        // International E.164 format (+[country][subscriber], 8-15 digits)
        if (preg_match('/^\+([1-9]\d{6,14})$/', $cleaned, $intl)) {
            $digits = $intl[1];
            $cc = '';
            foreach ([3, 2, 1] as $len) {
                $prefix = substr($digits, 0, $len);
                if (isset(self::COUNTRY_CODES[$prefix])) {
                    $cc = $prefix;
                    break;
                }
            }
            if ($cc === '') {
                $cc = substr($digits, 0, 2);
            }
            return [
                'valid'                => true,
                'e164'                 => '+' . $digits,
                'country_code'         => '+' . $cc,
                'country_label'        => self::COUNTRY_CODES[$cc] ?? "International (+{$cc})",
                'national_digits'      => substr($digits, strlen($cc)),
                'number_type'          => 'International E.164 Number',
                'is_official_helpline' => false,
            ];
        }

        return [
            'valid' => false,
            'error' => 'Invalid or incomplete phone number format. Enter a 10-digit Indian mobile number (+91 XXXXX XXXXX) or valid international E.164 number (+countrycode...).',
        ];
    }

    private function checkOptionalPhoneReputation(string $e164): array
    {
        $endpoint = $this->intel->getSetting('phone_reputation_api_url', 'PHONE_REPUTATION_API_URL');
        $apiKey   = $this->intel->getSetting('phone_reputation_api_key', 'PHONE_REPUTATION_API_KEY');
        if ($endpoint === '') {
            return [
                'configured' => false,
                'status'     => 'not_configured',
                'flagged'    => false,
                'message'    => 'Optional external phone reputation API not configured. Checked against FraudGuard community & SOC database.',
            ];
        }
        if (!function_exists('curl_init')) {
            return ['configured' => true, 'status' => 'unavailable', 'flagged' => false, 'message' => 'cURL unavailable.'];
        }
        $url = str_replace('{phone}', urlencode($e164), $endpoint);
        $ch = curl_init($url);
        $headers = ['Accept: application/json'];
        if ($apiKey !== '') {
            $headers[] = 'Authorization: Bearer ' . $apiKey;
        }
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => 6,
            CURLOPT_HTTPHEADER     => $headers,
            CURLOPT_SSL_VERIFYPEER => true,
        ]);
        $body = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        if ($code !== 200 || !$body) {
            return ['configured' => true, 'status' => 'unavailable', 'flagged' => false, 'message' => "External phone API unavailable (HTTP {$code})."];
        }
        $json = json_decode($body, true);
        $flagged = !empty($json['fraud']) || !empty($json['spam']) || (($json['fraud_score'] ?? 0) >= 75);
        return [
            'configured' => true,
            'status'     => 'checked',
            'flagged'    => $flagged,
            'message'    => $flagged ? 'External reputation provider flagged elevated spam/fraud risk.' : 'External reputation provider returned no active fraud flag.',
        ];
    }

    private function insufficientResult(string $submitted, string $reason): array
    {
        return [
            'detection_type'             => 'phone',
            'input_reference'            => $submitted,
            'normalized_number'          => '',
            'database_status'            => 'insufficient_information',
            'risk_score'                 => 0,
            'risk_level'                 => 'Inconclusive',
            'classification'             => 'insufficient_information',
            'findings'                   => [$reason],
            'evidence'                   => [
                RiskScoringService::evidence('phone_invalid', 'validation', 'Info', 'Insufficient / Invalid Phone Input', $reason, 0, 'local_engine', $submitted)
            ],
            'external_reputation_status' => ['status' => 'skipped'],
            'recommended_action'         => 'Provide a valid 10-digit Indian mobile number (+91) or full E.164 international phone number.',
            'summary'                    => $reason,
            'analyzed_at'                => date('Y-m-d H:i:s'),
        ];
    }
}
