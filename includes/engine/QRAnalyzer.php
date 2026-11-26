<?php
namespace FraudGuard\Engine;

use PDO;

/**
 * QR Code Fraud Investigation Analyzer
 * - Classifies decoded QR payloads: Website URL, UPI Payment QR, Payment Link, Phone/SMS, Plain Text, Malformed
 * - Routes URLs to URLAnalyzer and UPI payloads to UPIAnalyzer
 * - Never assumes a QR code is safe merely because it decoded
 * - Never opens decoded URLs automatically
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
        $payload = trim($decodedText);
        if ($payload === '') {
            return [
                'detection_type'             => 'qr',
                'decoding_status'            => 'failed',
                'qr_type'                    => 'unreadable',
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
            "QR Decoded as '{$qrType['label']}' (Decoding ≠ Safety)",
            'Successfully extracted QR payload. Note: A valid, scannable QR code can still link to phishing portals or fraudulent payment addresses.',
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
                    "Scanning this QR pre-fills a ₹" . number_format($amt, 2) . " debit request. Remember: scanning a QR code and entering your UPI PIN ALWAYS sends money out — it NEVER receives money.",
                    $amt >= 10000 ? 15 : 5,
                    'local_engine',
                    $destination
                );
            }
        } elseif ($qrType['type'] === 'url' || $qrType['type'] === 'payment_link') {
            $subAnalysis = $this->urlAnalyzer->analyze($payload, [
                'inspect_redirects' => $meta['inspect_redirects'] ?? true,
                'check_external'    => $meta['check_external'] ?? true,
            ]);
            $destination = $subAnalysis['normalized_url'] ?: $payload;
            $evidence = array_merge($evidence, $subAnalysis['evidence'] ?? []);
            $extStatus = $subAnalysis['external_reputation_status'] ?? $extStatus;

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
                'Medium',
                'QR Triggers Phone Call or SMS Action',
                'Scanning this QR initiates a phone call or pre-filled SMS. Attackers use SMS-trigger QRs for unauthorized SIM/account actions.',
                30,
                'local_engine',
                $payload
            );
        } elseif ($qrType['type'] === 'plain_text') {
            $lower = strtolower($payload);
            if (preg_match('/(upi|pin|otp|kyc|refund|cashback|receive|http|bit\.ly)/i', $lower)) {
                $evidence[] = RiskScoringService::evidence(
                    'qr_suspicious_text',
                    'social_engineering',
                    'Medium',
                    'Suspicious Keywords in Plain-Text QR',
                    'Text payload contains payment, OTP, or link-related terms.',
                    28,
                    'local_engine',
                    mb_substr($payload, 0, 200)
                );
            }
        } elseif ($qrType['type'] === 'malformed') {
            $evidence[] = RiskScoringService::evidence(
                'qr_malformed',
                'qr_decoding',
                'Medium',
                'Malformed or Unsupported QR URI Scheme',
                'The QR contains an unusual or malformed URI scheme (e.g. javascript:, data:, file:, intent:) that should not be executed.',
                45,
                'local_engine',
                mb_substr($payload, 0, 200)
            );
        }

        $scored = $this->scorer->score($evidence, true);

        $recommended = match ($scored['risk_level']) {
            'Critical', 'High' => 'Do NOT open this QR destination or authorize any UPI PIN entry. Report the QR code if received from an unknown sender.',
            'Medium' => 'Verify the destination or payee identity independently before proceeding. Never enter a UPI PIN to receive money.',
            default => 'No immediate threat indicators triggered. Still verify the URL or merchant name shown in your UPI app before taking action.',
        };

        return [
            'detection_type'             => 'qr',
            'decoding_status'            => 'decoded',
            'decoder_source'             => $meta['decoder_source'] ?? 'client_jsqr',
            'qr_type'                    => $qrType['type'],
            'qr_type_label'              => $qrType['label'],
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
            'summary'                    => "QR ({$qrType['label']}) targeting '{$destination}' classified as {$scored['risk_level']} Risk ({$scored['risk_score']}/100).",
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
}
