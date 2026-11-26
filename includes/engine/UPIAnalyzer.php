<?php
namespace FraudGuard\Engine;

use PDO;

/**
 * Suspicious UPI ID & Payment URI Investigation Analyzer
 * - Validates UPI VPA syntax & known NPCI/PSP handles
 * - Parses upi://pay?... payment URIs (pa, pn, am, tn, tr, mc)
 * - Checks shared fraud_indicators + indicator_reports + incidents database
 * - Explicitly avoids fabricating bank account ownership or verifying real holder names
 */
class UPIAnalyzer
{
    private PDO $pdo;
    private ThreatIntelligenceService $intel;
    private RiskScoringService $scorer;

    private const KNOWN_UPI_HANDLES = [
        'ybl' => 'PhonePe (Yes Bank)',
        'ibl' => 'PhonePe (ICICI Bank)',
        'axl' => 'PhonePe (Axis Bank)',
        'okhdfcbank' => 'Google Pay (HDFC Bank)',
        'okicici'    => 'Google Pay (ICICI Bank)',
        'okaxis'     => 'Google Pay (Axis Bank)',
        'oksbi'      => 'Google Pay (SBI)',
        'paytm'      => 'Paytm Payments / Merchant',
        'ptyes'      => 'Paytm (Yes Bank)',
        'ptaxis'     => 'Paytm (Axis Bank)',
        'pthdfc'     => 'Paytm (HDFC Bank)',
        'ptsbi'      => 'Paytm (SBI)',
        'apl'        => 'Amazon Pay (Axis Bank)',
        'rapl'       => 'Amazon Pay (RBL)',
        'upi'        => 'BHIM UPI',
        'icici'      => 'ICICI Bank',
        'hdfcbank'   => 'HDFC Bank',
        'sbi'        => 'State Bank of India',
        'axisbank'   => 'Axis Bank',
        'kotak'      => 'Kotak Mahindra Bank',
        'indus'      => 'IndusInd Bank',
        'yesbank'    => 'Yes Bank',
        'pnb'        => 'Punjab National Bank',
        'bob'        => 'Bank of Baroda',
        'barodampay' => 'Bank of Baroda',
        'cnrb'       => 'Canara Bank',
        'unionbank'  => 'Union Bank of India',
        'idbi'       => 'IDBI Bank',
        'idfcbank'   => 'IDFC FIRST Bank',
        'federal'    => 'Federal Bank',
        'fbl'        => 'Federal Bank',
        'bandhan'    => 'Bandhan Bank',
        'rbl'        => 'RBL Bank',
        'airtel'     => 'Airtel Payments Bank',
        'jio'        => 'Jio Payments Bank',
        'waicici'    => 'WhatsApp Pay (ICICI)',
        'wahdfcbank' => 'WhatsApp Pay (HDFC)',
        'waaxis'     => 'WhatsApp Pay (Axis)',
        'wasbi'      => 'WhatsApp Pay (SBI)',
        'slice'      => 'Slice',
        'jupiteraxis'=> 'Jupiter',
        'postbank'   => 'India Post Payments Bank',
        'mahb'       => 'Bank of Maharashtra',
    ];

    public function __construct(PDO $pdo, ThreatIntelligenceService $intel, RiskScoringService $scorer)
    {
        $this->pdo = $pdo;
        $this->intel = $intel;
        $this->scorer = $scorer;
    }

    public function analyze(string $rawInput): array
    {
        $submitted = trim($rawInput);
        if ($submitted === '') {
            return $this->invalidResult($submitted, 'Please enter a UPI ID (e.g. name@okhdfcbank) or upi://pay payment link.');
        }

        $upiMeta = $this->parseUpiInput($submitted);
        if (!$upiMeta['valid']) {
            return $this->invalidResult($submitted, $upiMeta['error']);
        }

        $vpa = $upiMeta['vpa'];
        [$localPart, $handle] = explode('@', $vpa, 2);
        $pspLabel = self::KNOWN_UPI_HANDLES[$handle] ?? 'Unlisted / Custom Bank Handle (@' . $handle . ')';

        $evidence = [];
        $evidence[] = RiskScoringService::evidence(
            'upi_syntax_valid',
            'format_validation',
            'Info',
            "Valid UPI Identifier Format ({$pspLabel})",
            "VPA '{$vpa}' matches standard UPI syntax. Important: Valid-looking UPI syntax does NOT prove the recipient is legitimate, and FraudGuard cannot verify actual bank account ownership without an authorised NPCI/banking API.",
            0,
            'local_engine',
            $vpa
        );

        // Check unlisted handle
        if (!isset(self::KNOWN_UPI_HANDLES[$handle])) {
            $evidence[] = RiskScoringService::evidence(
                'upi_unknown_handle',
                'upi_fraud',
                'Low',
                "Unrecognized PSP Handle (@{$handle})",
                "Handle '@{$handle}' is not in FraudGuard's standard Indian bank/PSP handle directory. Confirm the payee name inside your UPI app before paying.",
                15,
                'local_engine',
                $vpa
            );
        }

        // Deceptive VPA keywords (matches both word-separated & concatenated handles like sbikyc@ybl or refund99@paytm)
        $checkText = strtolower($localPart . ' ' . ($upiMeta['payee_name'] ?? '') . ' ' . ($upiMeta['note'] ?? ''));
        if (preg_match('/(refund|cashback|helpline|customer[\-_]?care|support|helpdesk|kyc|prize|lottery|reward|army|canteen|escrow|police|cbi|verify|claim|challan|customs|tax|fine|sbi|hdfc|icici|rbi|npci|paytmcare)/i', $checkText, $km)) {
            $evidence[] = RiskScoringService::evidence(
                'upi_deceptive_keywords',
                'upi_fraud',
                'High',
                "Deceptive Impersonation Keyword in UPI Identifier ('{$km[1]}')",
                "The UPI handle or payment note contains '{$km[1]}', a pattern heavily abused in fake refund, fake bank/KYC, and customer-care scams.",
                42,
                'local_engine',
                $vpa,
                'upi_lexical'
            );
        }

        // Disposable / burner high-digit VPA pattern (e.g. pay99482@ybl, user881234@okaxis)
        if (preg_match('/^(?:pay|user|merch|acct|id|q|shop)\d{4,}$|^[a-z]{1,3}\d{6,}$/i', $localPart) && !preg_match('/^[6-9]\d{9}$/', $localPart)) {
            $evidence[] = RiskScoringService::evidence(
                'upi_burner_pattern',
                'upi_fraud',
                'Medium',
                'Auto-Generated / Disposable Burner UPI Pattern',
                "Local handle '{$localPart}' uses a short prefix plus digits commonly created in bulk for disposable mule accounts.",
                30,
                'local_engine',
                $vpa,
                'upi_lexical'
            );
        }

        // Scan-to-receive / collect-trap wording in note
        if (preg_match('/(receive|credit|claim|cashback|won|prize)/i', (string)($upiMeta['note'] ?? ''))) {
            $evidence[] = RiskScoringService::evidence(
                'upi_receive_trap',
                'upi_fraud',
                'Critical',
                'Potential "Pay-to-Receive" UPI Trap in Transaction Note',
                'Transaction note suggests receiving/claiming funds. Entering a UPI PIN on a payment request ALWAYS debits your account — never credits it.',
                50,
                'local_engine',
                $vpa,
                'upi_lexical'
            );
        }

        // Community fraud_indicators DB lookup
        $dbLookup = $this->intel->lookupIndicator('upi', $vpa);
        $incidentMentions = $this->intel->searchIncidentMentions($vpa);

        $dbStatus = 'no_reports';
        if ($dbLookup['found']) {
            $dbStatus = $dbLookup['status_label'];
            if ($dbStatus === 'admin_verified') {
                $evidence[] = RiskScoringService::evidence(
                    'upi_admin_verified',
                    $dbLookup['primary_category'] ?: 'upi_fraud',
                    'Critical',
                    "Admin-Verified Fraudulent UPI ID ({$dbLookup['verified_reports']} verified / {$dbLookup['total_reports']} total)",
                    "This UPI ID has admin-verified fraud complaints in FraudGuard. " . ($dbLookup['risk_notes'] ?: ''),
                    85,
                    'community_db',
                    $vpa
                );
            } elseif ($dbStatus === 'multiple_complaints') {
                $evidence[] = RiskScoringService::evidence(
                    'upi_multiple_complaints',
                    $dbLookup['primary_category'] ?: 'upi_fraud',
                    'High',
                    "Multiple Fraud Complaints Against UPI ID ({$dbLookup['total_reports']} reports)",
                    'Multiple complaints have been filed against this UPI identifier and await admin review.',
                    65,
                    'community_db',
                    $vpa
                );
            } elseif ($dbStatus === 'disputed') {
                $evidence[] = RiskScoringService::evidence(
                    'upi_disputed',
                    'disputed',
                    'Low',
                    'Disputed Reports on Record',
                    'Previous reports against this UPI ID were marked disputed during admin review.',
                    15,
                    'community_db',
                    $vpa
                );
            } else {
                $evidence[] = RiskScoringService::evidence(
                    'upi_previously_reported',
                    $dbLookup['primary_category'] ?: 'upi_fraud',
                    'Medium',
                    "Previously Reported UPI ID ({$dbLookup['pending_reports']} pending review)",
                    'A complaint has been logged against this UPI ID and is awaiting admin verification.',
                    45,
                    'community_db',
                    $vpa
                );
            }
        } elseif (!empty($incidentMentions)) {
            $dbStatus = 'previously_reported';
            $refs = implode(', ', array_column($incidentMentions, 'reference_id'));
            $evidence[] = RiskScoringService::evidence(
                'upi_incident_match',
                'upi_fraud',
                'High',
                'UPI ID Matched in SOC Incident Dockets',
                "This UPI ID appears in filed fraud incident dockets: {$refs}.",
                60,
                'community_db',
                $vpa
            );
        } else {
            $evidence[] = RiskScoringService::evidence(
                'upi_no_reports',
                'database_lookup',
                'Info',
                'No Previous Complaints Found in FraudGuard Database',
                'No fraud complaints were found for this UPI ID in FraudGuard. Always verify the verified banking name shown inside your UPI app before entering your PIN.',
                0,
                'community_db',
                $vpa
            );
        }

        $scored = $this->scorer->score($evidence, true);

        // Unknown unreported VPAs without positive verification must NEVER display as green "Safe"
        if (!$dbLookup['found'] && empty($incidentMentions) && $scored['risk_score'] < 30) {
            $scored['risk_level'] = 'Unverified';
            $scored['classification'] = 'unverified_no_reports';
        }

        $recommended = match ($scored['risk_level']) {
            'Critical' => 'Do NOT authorize any payment or enter your UPI PIN for this VPA. Report attempted fraud to 1930 / cybercrime.gov.in.',
            'High'     => 'Strong warning indicators detected. Verify the recipient identity independently before sending money.',
            'Medium'   => 'Verify the registered beneficiary name shown in your UPI app; remember you never enter a UPI PIN to receive funds.',
            'Unverified' => 'No prior fraud complaints in local DB, but account ownership is NOT verified. Confirm the exact banking name inside your UPI app before paying.',
            default    => 'Confirm the payee name inside your banking app before confirming any transfer.',
        };

        return [
            'detection_type'             => 'upi',
            'input_reference'            => $submitted,
            'normalized_upi'             => $vpa,
            'psp_provider'               => $pspLabel,
            'upi_uri_metadata'           => $upiMeta,
            'database_status'            => $dbStatus,
            'community_report'           => $dbLookup,
            'incident_mentions'          => $incidentMentions,
            'risk_score'                 => $scored['risk_score'],
            'risk_level'                 => $scored['risk_level'],
            'classification'             => $scored['classification'],
            'findings'                   => array_map(fn($e) => $e['title'] . ': ' . $e['detail'], $scored['evidence']),
            'evidence'                   => $scored['evidence'],
            'external_reputation_status' => ['status' => 'not_applicable', 'note' => 'NPCI account holder lookup requires authorised banking PSP integration.'],
            'recommended_action'         => $recommended,
            'summary'                    => "UPI VPA '{$vpa}' ({$pspLabel}): {$scored['risk_level']} Risk ({$scored['risk_score']}/100).",
            'disclaimer'                 => $scored['disclaimer'],
            'analyzed_at'                => date('Y-m-d H:i:s'),
        ];
    }

    public function parseUpiInput(string $input): array
    {
        $trimmed = trim($input);

        // Case 1: upi://pay?pa=...&pn=...&am=...
        if (stripos($trimmed, 'upi://') === 0) {
            $parts = @parse_url($trimmed);
            parse_str($parts['query'] ?? '', $q);
            $pa = strtolower(trim((string)($q['pa'] ?? '')));
            if ($pa === '' || !preg_match('/^[a-z0-9.\-_]{2,64}@[a-z0-9]{2,32}$/', $pa)) {
                return ['valid' => false, 'error' => 'UPI payment URI does not contain a valid payee VPA (pa parameter).'];
            }
            return [
                'valid'        => true,
                'is_uri'       => true,
                'vpa'          => $pa,
                'payee_name'   => trim((string)($q['pn'] ?? '')),
                'amount'       => trim((string)($q['am'] ?? '')),
                'currency'     => strtoupper(trim((string)($q['cu'] ?? 'INR'))),
                'note'         => trim((string)($q['tn'] ?? '')),
                'txn_ref'      => trim((string)($q['tr'] ?? '')),
                'merchant_code'=> trim((string)($q['mc'] ?? '')),
            ];
        }

        // Case 2: Direct VPA or extracted VPA from short string
        $candidate = strtolower($trimmed);
        if (preg_match('/^([a-z0-9.\-_]{2,64}@[a-z0-9]{2,32})$/', $candidate, $m)) {
            return [
                'valid'         => true,
                'is_uri'        => false,
                'vpa'           => $m[1],
                'payee_name'    => '',
                'amount'        => '',
                'currency'      => 'INR',
                'note'          => '',
                'txn_ref'       => '',
                'merchant_code' => '',
            ];
        }

        return [
            'valid' => false,
            'error' => 'Invalid UPI ID format. A valid UPI ID looks like username@bankhandle (e.g. merchant@okhdfcbank) or a upi://pay?... QR payload.',
        ];
    }

    private function invalidResult(string $submitted, string $reason): array
    {
        return [
            'detection_type'             => 'upi',
            'input_reference'            => $submitted,
            'normalized_upi'             => '',
            'database_status'            => 'insufficient_information',
            'risk_score'                 => 0,
            'risk_level'                 => 'Inconclusive',
            'classification'             => 'invalid_input',
            'findings'                   => [$reason],
            'evidence'                   => [
                RiskScoringService::evidence('upi_invalid', 'validation', 'Info', 'Invalid UPI Identifier', $reason, 0, 'local_engine', $submitted)
            ],
            'external_reputation_status' => ['status' => 'skipped'],
            'recommended_action'         => 'Check the UPI ID spelling (name@handle) or scan the UPI QR code.',
            'summary'                    => $reason,
            'analyzed_at'                => date('Y-m-d H:i:s'),
        ];
    }
}
