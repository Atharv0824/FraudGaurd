<?php
namespace FraudGuard\Engine;

use PDO;

/**
 * QR Code Fraud Investigation Analyzer
 * - Classifies decoded QR payloads: Website URL, UPI Payment QR, Payment Link, Phone/SMS, Plain Text, Malformed
 * - Routes URLs to URLAnalyzer and UPI payloads to UPIAnalyzer
 * - Extracts and inspects any secondary/redirect/embedded links inside QR payloads
 * - Outputs explicit green ('safe') vs red ('unsafe') signal status for the QR scanner UI
 */
class QRAnalyzer
{
    private PDO $pdo;
    private URLAnalyzer $urlAnalyzer;
    private UPIAnalyzer $upiAnalyzer;
    private RiskScoringService $scorer;

    private const PAYMENT_GATEWAY_HOSTS = [
        'razorpay.com', 'rzp.io', 'payu.in', 'cashfree.com', 'instamojo.com',
        'paytm.me', 'phon.pe', 'gpay.app.goo.gl', 'bharatpe.in', 'stripe.com', 'paypal.me'
    ];

    public function __construct(PDO $pdo, URLAnalyzer $urlAnalyzer, UPIAnalyzer $upiAnalyzer, RiskScoringService $scorer)
    {
        $this->pdo = $pdo;
        $this->urlAnalyzer = $urlAnalyzer;
        $this->upiAnalyzer = $upiAnalyzer;
        $this->scorer = $scorer;
    }

    public function analyzeDecodedPayload(string $decodedText, array $meta = []): array
    {
        $payload = $this->sanitizeUtf8(trim($decodedText));
        if ($payload === '') {
            return [
                'detection_type'             => 'qr',
                'decoding_status'            => 'failed',
                'qr_type'                    => 'unreadable',
                'signal'                     => 'inconclusive',
                'signal_label'               => 'Unreadable / Empty QR',
                'input_reference'            => '[Unreadable QR]',
                'destination_or_identifier'  => '',
                'risk_score'                 => 0,
                'risk_level'                 => 'Inconclusive',
                'classification'             => 'inconclusive',
                'findings'                   => ['No QR code payload could be decoded from the supplied image or input.'],
                'evidence'                   => [
                    RiskScoringService::evidence('qr_unreadable', 'qr', 'Info', 'QR Decoding Failed / Empty', 'Ensure the QR code is sharp, well-lit, and unobstructed.', 0, 'local_engine', '')
                ],
                'external_reputation_status' => ['status' => 'skipped'],
                'recommended_action'         => 'Do not trust unverified QR codes. Try uploading a clearer image or scanning with better lighting.',
                'summary'                    => 'QR code could not be decoded.',
                'analyzed_at'                => date('Y-m-d H:i:s'),
            ];
        }

        $qrType = $this->classifyPayload($payload);
        $evidence = [];
        $subAnalysis = null;
        $destination = $payload;
        $extStatus = ['status' => 'not_applicable'];

        $evidence[] = RiskScoringService::evidence(
            'qr_decoded',
            'qr_decoding',
            'Info',
            "QR Decoded as '{$qrType['label']}'",
            'Successfully extracted QR payload safely without opening links or triggering payments.',
            0,
            'local_engine',
            mb_substr($payload, 0, 200)
        );

        if ($qrType['type'] === 'upi_payment') {
            $subAnalysis = $this->upiAnalyzer->analyze($payload);
            $destination = $subAnalysis['normalized_upi'] ?: $payload;
            $evidence = array_merge($evidence, $subAnalysis['evidence'] ?? []);
            $extStatus = $subAnalysis['external_reputation_status'] ?? $extStatus;

            // Extra QR-specific UPI checks
            $upiMeta = $subAnalysis['upi_uri_metadata'] ?? [];
            if (!empty($upiMeta['amount']) && (float)$upiMeta['amount'] > 0) {
                $amt = (float)$upiMeta['amount'];
                $evidence[] = RiskScoringService::evidence(
                    'qr_fixed_amount',
                    'upi_fraud',
                    $amt >= 10000 ? 'Medium' : 'Info',
                    "Pre-Filled Payment Amount: ₹" . number_format($amt, 2),
                    "Scanning this QR pre-fills a ₹" . number_format($amt, 2) . " debit request. Entering your UPI PIN ALWAYS sends money out — it NEVER receives money.",
                    $amt >= 10000 ? 15 : 5,
                    'local_engine',
                    $destination
                );
            }

            // Detect any hidden web URL inside upi://pay parameters (url=, tn=, pn=)
            $upiQueryStr = (string)(parse_url($payload, PHP_URL_QUERY) ?? '');
            parse_str($upiQueryStr, $upiParams);
            $upiTextToScan = trim(
                (string)($upiParams['url'] ?? '') . ' ' .
                (string)($upiMeta['note'] ?? '') . ' ' .
                (string)($upiMeta['payee_name'] ?? '')
            );
            $embeddedUrls = $this->extractUrlsFromText($upiTextToScan);
            if (!empty($upiParams['url']) || !empty($embeddedUrls)) {
                $firstLink = !empty($upiParams['url']) ? trim((string)$upiParams['url']) : $embeddedUrls[0];
                $linkAnalysis = $this->urlAnalyzer->analyze($firstLink, [
                    'inspect_redirects' => $meta['inspect_redirects'] ?? true,
                    'check_external'    => $meta['check_external'] ?? true,
                    'max_redirect_hops' => 3,
                ]);
                $evidence = array_merge($evidence, $linkAnalysis['evidence'] ?? []);
                $evidence[] = RiskScoringService::evidence(
                    'qr_embedded_link_in_upi',
                    'upi_fraud',
                    'High',
                    'External Link Embedded Inside UPI QR',
                    "This UPI QR carries an external link ({$firstLink}). Standard merchant payment QRs do not embed web redirect links.",
                    65,
                    'local_engine',
                    $firstLink
                );
            }
        } elseif ($qrType['type'] === 'url' || $qrType['type'] === 'payment_link') {
            $subAnalysis = $this->urlAnalyzer->analyze($payload, [
                'inspect_redirects' => $meta['inspect_redirects'] ?? true,
                'check_external'    => $meta['check_external'] ?? true,
                'max_redirect_hops' => 3,
            ]);
            $destination = $subAnalysis['normalized_url'] ?: $payload;
            $evidence = array_merge($evidence, $subAnalysis['evidence'] ?? []);
            $extStatus = $subAnalysis['external_reputation_status'] ?? $extStatus;

            // Elevate any redirect/shortener/other-link/unencrypted-HTTP/suspicious URL indicators to Unsafe for QR codes
            $ruleKeys = array_column($subAnalysis['evidence'] ?? [], 'rule_key');
            if (in_array('url_shortener', $ruleKeys, true)) {
                $evidence[] = RiskScoringService::evidence(
                    'qr_shortened_link',
                    'obfuscation',
                    'High',
                    'Shortened / Concealed Destination Link in QR',
                    'This QR uses a URL shortener that redirects you to another hidden website. Avoid scanning shortened QR links.',
                    68,
                    'local_engine',
                    $destination
                );
            }
            if (in_array('url_cross_domain_redirect', $ruleKeys, true)) {
                $finalDest = $subAnalysis['redirect_analysis']['final_url'] ?? $destination;
                $evidence[] = RiskScoringService::evidence(
                    'qr_redirect_other_link',
                    'obfuscation',
                    'High',
                    'QR Redirects to a Different External Link',
                    "Scanning this QR bounces you to another domain ({$finalDest}). Cross-domain QR redirects are flagged Unsafe.",
                    70,
                    'local_engine',
                    $finalDest
                );
            }
            if (in_array('url_no_https', $ruleKeys, true)) {
                $evidence[] = RiskScoringService::evidence(
                    'qr_unencrypted_http',
                    'transport_security',
                    'High',
                    'Unsafe Unencrypted HTTP Link in QR',
                    'QR points to plain HTTP instead of encrypted HTTPS. Treat unencrypted QR links as unsafe.',
                    62,
                    'local_engine',
                    $destination
                );
            }
            foreach (($subAnalysis['evidence'] ?? []) as $evItem) {
                if (($evItem['rule_key'] ?? '') === 'url_suspicious_query' && ($evItem['weight'] ?? 0) >= 25) {
                    $evidence[] = RiskScoringService::evidence(
                        'qr_query_redirect_link',
                        'phishing',
                        'High',
                        'QR Link Carries Secondary Redirect Link',
                        'The QR URL contains another embedded link or redirect parameter that can forward you to an untrusted site.',
                        65,
                        'local_engine',
                        $destination
                    );
                    break;
                }
            }

            if ($qrType['type'] === 'payment_link') {
                $evidence[] = RiskScoringService::evidence(
                    'qr_payment_link',
                    'upi_fraud',
                    'Medium',
                    'QR Encodes a Web Payment Link',
                    'This QR redirects to an online payment link rather than a standard merchant VPA. Verify the merchant identity before paying.',
                    15,
                    'local_engine',
                    $destination
                );
            }
        } elseif ($qrType['type'] === 'phone_tel' || $qrType['type'] === 'sms') {
            $evidence[] = RiskScoringService::evidence(
                'qr_tel_sms',
                'social_engineering',
                'High',
                'QR Triggers Phone Call or SMS Action',
                'Scanning this QR initiates a phone call or pre-filled SMS. Attackers use SMS-trigger QRs for unauthorized SIM/account actions.',
                62,
                'local_engine',
                $payload
            );
        } elseif ($qrType['type'] === 'plain_text') {
            $embeddedUrls = $this->extractUrlsFromText($payload);
            if (!empty($embeddedUrls)) {
                $firstLink = $embeddedUrls[0];
                $subAnalysis = $this->urlAnalyzer->analyze($firstLink, [
                    'inspect_redirects' => $meta['inspect_redirects'] ?? true,
                    'check_external'    => $meta['check_external'] ?? true,
                    'max_redirect_hops' => 3,
                ]);
                $destination = $subAnalysis['normalized_url'] ?: $firstLink;
                $evidence = array_merge($evidence, $subAnalysis['evidence'] ?? []);
                $extStatus = $subAnalysis['external_reputation_status'] ?? $extStatus;
                $evidence[] = RiskScoringService::evidence(
                    'qr_embedded_link_in_text',
                    'phishing',
                    'High',
                    'Embedded Link Detected Inside QR Text',
                    "This text QR hides a web link ({$destination}). Verify the link carefully before opening it.",
                    65,
                    'local_engine',
                    $destination
                );
            }
            $lower = strtolower($payload);
            if (preg_match('/(upi|pin|otp|kyc|refund|cashback|receive|http|bit\.ly)/i', $lower)) {
                $evidence[] = RiskScoringService::evidence(
                    'qr_suspicious_text',
                    'social_engineering',
                    'Medium',
                    'Suspicious Keywords in Plain-Text QR',
                    'Text payload contains payment, OTP, or link-related terms.',
                    35,
                    'local_engine',
                    mb_substr($payload, 0, 200)
                );
            }
        } elseif ($qrType['type'] === 'malformed') {
            $evidence[] = RiskScoringService::evidence(
                'qr_malformed',
                'qr_decoding',
                'High',
                'Unsafe or Executable QR URI Scheme',
                'The QR contains an unusual or executable URI scheme (e.g. javascript:, data:, file:, intent:) that must not be executed.',
                75,
                'local_engine',
                mb_substr($payload, 0, 200)
            );
        }

        $scored = $this->scorer->score($evidence, true);

        // Any security/phishing/obfuscation/redirect warning on a QR URL maps to Unsafe (Red)
        if (($qrType['type'] === 'url' || $qrType['type'] === 'payment_link') && $scored['risk_score'] > 0 && $scored['risk_score'] < 60) {
            $scored['risk_score'] = 65;
            $scored['risk_level'] = $this->scorer->classifyScore($scored['risk_score']);
            $scored['classification'] = 'high_risk';
        }

        $isUnsafe = in_array($scored['risk_level'], ['Critical', 'High', 'Medium'], true)
            || ($scored['risk_score'] >= 30)
            || (($qrType['type'] === 'url' || $qrType['type'] === 'payment_link') && $scored['risk_score'] > 0);
        $signal = $isUnsafe ? 'unsafe' : 'safe';
        $signalLabel = $isUnsafe ? 'Unsafe — Malicious or Other Link Detected' : 'Fair & Safe QR';

        $recommended = match ($scored['risk_level']) {
            'Critical', 'High' => 'UNSAFE: Do NOT open this QR destination or authorize any UPI PIN entry. Report the QR code if received from an unknown sender.',
            'Medium' => 'UNSAFE / SUSPICIOUS: Verify the destination or payee identity independently before proceeding. Never enter a UPI PIN to receive money.',
            default => 'SAFE / FAIR: No malicious indicators, hidden links, or unsafe redirects detected. Still verify the exact recipient name in your UPI app if paying.',
        };

        return [
            'detection_type'             => 'qr',
            'decoding_status'            => 'decoded',
            'decoder_source'             => $meta['decoder_source'] ?? 'client_jsqr',
            'qr_type'                    => $qrType['type'],
            'qr_type_label'              => $qrType['label'],
            'signal'                     => $signal,
            'signal_label'               => $signalLabel,
            'input_reference'            => mb_substr($payload, 0, 300),
            'decoded_content'            => $payload,
            'destination_or_identifier'  => $destination,
            'sub_analysis'               => $subAnalysis,
            'risk_score'                 => $scored['risk_score'],
            'risk_level'                 => $scored['risk_level'],
            'classification'             => $scored['classification'],
            'findings'                   => array_map(fn($e) => $e['title'] . ': ' . $e['detail'], $scored['evidence']),
            'evidence'                   => $scored['evidence'],
            'external_reputation_status' => $extStatus,
            'recommended_action'         => $recommended,
            'summary'                    => "QR ({$qrType['label']}) targeting '{$destination}' — {$signalLabel} ({$scored['risk_score']}/100).",
            'disclaimer'                 => $scored['disclaimer'],
            'analyzed_at'                => date('Y-m-d H:i:s'),
        ];
    }

    public function classifyPayload(string $payload): array
    {
        $low = strtolower(trim($payload));
        if (str_starts_with($low, 'upi://pay') || str_starts_with($low, 'upi://')) {
            return ['type' => 'upi_payment', 'label' => 'UPI Payment QR'];
        }
        if (preg_match('/^[a-z0-9.\-_]{2,64}@[a-z0-9]{2,32}$/i', $payload)) {
            return ['type' => 'upi_payment', 'label' => 'UPI Identifier (VPA)'];
        }
        if (preg_match('/^https?:\/\//i', $payload)) {
            $host = strtolower(preg_replace('/^www\./', '', (string)(parse_url($payload, PHP_URL_HOST) ?? '')));
            foreach (self::PAYMENT_GATEWAY_HOSTS as $pg) {
                if ($host === $pg || str_ends_with($host, '.' . $pg)) {
                    return ['type' => 'payment_link', 'label' => 'Payment Link QR'];
                }
            }
            return ['type' => 'url', 'label' => 'Website URL QR'];
        }
        if (preg_match('/^(?:www\.|bit\.ly\/|tinyurl\.com\/|t\.co\/|rb\.gy\/|cutt\.ly\/)/i', $low)) {
            return ['type' => 'url', 'label' => 'Website URL QR'];
        }
        if (str_starts_with($low, 'tel:')) {
            return ['type' => 'phone_tel', 'label' => 'Phone Call Trigger QR'];
        }
        if (str_starts_with($low, 'sms:') || str_starts_with($low, 'smsto:')) {
            return ['type' => 'sms', 'label' => 'SMS Trigger QR'];
        }
        if (str_starts_with($low, 'wifi:')) {
            return ['type' => 'wifi', 'label' => 'Wi-Fi Configuration QR'];
        }
        if (preg_match('/^(javascript|data|vbscript|file|intent):/i', $low)) {
            return ['type' => 'malformed', 'label' => 'Unsafe / Executable URI QR'];
        }
        return ['type' => 'plain_text', 'label' => 'Plain Text QR'];
    }

    private function extractUrlsFromText(string $text): array
    {
        if (trim($text) === '') {
            return [];
        }
        $urls = [];
        if (preg_match_all('/(?:https?:\/\/|www\.|bit\.ly\/|tinyurl\.com\/|t\.co\/|rb\.gy\/|cutt\.ly\/|shorturl\.at\/)[^\s<>"\'\)]+/i', $text, $m)) {
            foreach ($m[0] as $raw) {
                $clean = rtrim($raw, '.,;:!?');
                if ($clean !== '') {
                    $urls[] = $clean;
                }
            }
        }
        return array_values(array_unique($urls));
    }

    private function sanitizeUtf8(string $val): string
    {
        if ($val === '') {
            return '';
        }
        if (function_exists('mb_check_encoding') && mb_check_encoding($val, 'UTF-8')) {
            return $val;
        }
        if (function_exists('mb_convert_encoding')) {
            $converted = @mb_convert_encoding($val, 'UTF-8', 'UTF-8,ISO-8859-1,Windows-1252');
            if (is_string($converted)) {
                return $converted;
            }
        }
        return (string)@preg_replace('/[^\x09\x0A\x0D\x20-\x7E]/', '', $val);
    }
}
