<?php
namespace FraudGuard\Engine;

use PDO;

/**
 * Unified Email Scam & Phishing Analyzer
 * Shared by BOTH Automatic Gmail Scanning and Manual Email / .eml Inspection.
 * - Safe MIME email parser (multipart, base64, quoted-printable, attachment metadata without execution)
 * - SPF, DKIM, DMARC extraction (explicitly notes passing authentication does NOT guarantee safety)
 * - Routes all extracted URLs through URLAnalyzer
 * - Checks sender domain, Reply-To mismatch, brand impersonation, OTP/credential requests, Indian scam patterns
 * - Optional Gemini AI classifier when configured
 */
class EmailAnalyzer
{
    private PDO $pdo;
    private URLAnalyzer $urlAnalyzer;
    private ThreatIntelligenceService $intel;
    private RiskScoringService $scorer;

    private const FREE_WEBMAIL_DOMAINS = [
        'gmail.com', 'googlemail.com', 'yahoo.com', 'yahoo.co.in', 'yahoo.in',
        'outlook.com', 'hotmail.com', 'live.com', 'msn.com', 'proton.me',
        'protonmail.com', 'rediffmail.com', 'aol.com', 'icloud.com', 'yandex.com', 'zoho.com'
    ];

    private const DANGEROUS_EXTENSIONS = ['apk', 'exe', 'bat', 'cmd', 'scr', 'vbs', 'vbe', 'js', 'jse', 'ps1', 'iso', 'img', 'msi', 'hta', 'jar', 'lnk'];
    private const MACRO_EXTENSIONS = ['docm', 'xlsm', 'pptm', 'html', 'htm', 'zip', 'rar', '7z'];

    private const BRAND_DOMAIN_MAP = [
        'sbi'         => ['label' => 'State Bank of India (SBI)', 'domains' => ['sbi.co.in', 'onlinesbi.sbi', 'sbi.co', 'sbicard.com']],
        'hdfc'        => ['label' => 'HDFC Bank', 'domains' => ['hdfcbank.com', 'hdfcbank.net']],
        'icici'       => ['label' => 'ICICI Bank', 'domains' => ['icicibank.com']],
        'axis'        => ['label' => 'Axis Bank', 'domains' => ['axisbank.com']],
        'kotak'       => ['label' => 'Kotak Mahindra Bank', 'domains' => ['kotak.com']],
        'rbi'         => ['label' => 'Reserve Bank of India (RBI)', 'domains' => ['rbi.org.in']],
        'sebi'        => ['label' => 'SEBI', 'domains' => ['sebi.gov.in']],
        'cbi'         => ['label' => 'CBI / Law Enforcement', 'domains' => ['cbi.gov.in', 'cybercrime.gov.in']],
        'police'      => ['label' => 'Police / Cyber Cell', 'domains' => ['gov.in', 'nic.in', 'police.gov.in']],
        'customs'     => ['label' => 'Indian Customs / Airport', 'domains' => ['cbic.gov.in', 'icegate.gov.in']],
        'income tax'  => ['label' => 'Income Tax Department', 'domains' => ['incometax.gov.in', 'incometaxindia.gov.in']],
        'npci'        => ['label' => 'NPCI / UPI', 'domains' => ['npci.org.in']],
        'paytm'       => ['label' => 'Paytm', 'domains' => ['paytm.com', 'paytmbank.com']],
        'phonepe'     => ['label' => 'PhonePe', 'domains' => ['phonepe.com']],
        'amazon'      => ['label' => 'Amazon', 'domains' => ['amazon.in', 'amazon.com']],
        'flipkart'    => ['label' => 'Flipkart', 'domains' => ['flipkart.com']],
        'bescom'      => ['label' => 'Electricity Utility (DISCOM)', 'domains' => ['bescom.karnataka.gov.in', 'uppcl.org', 'mahadiscom.in']],
        'uppcl'       => ['label' => 'Electricity Utility (UPPCL)', 'domains' => ['uppcl.org']],
    ];

    public function __construct(PDO $pdo, URLAnalyzer $urlAnalyzer, ThreatIntelligenceService $intel, RiskScoringService $scorer)
    {
        $this->pdo = $pdo;
        $this->urlAnalyzer = $urlAnalyzer;
        $this->intel = $intel;
        $this->scorer = $scorer;
    }

    /**
     * Safely parse raw RFC 5322 / MIME .eml email without executing anything.
     */
    public function parseMimeEmail(string $rawEml): array
    {
        $normalized = str_replace(["\r\n", "\r"], "\n", $rawEml);
        $parts = explode("\n\n", $normalized, 2);
        $headerText = $parts[0] ?? '';
        $bodyRaw = $parts[1] ?? '';

        $hasHeaders = (bool)preg_match('/^(From|Subject|Reply-To|Return-Path|Authentication-Results|Date|MIME-Version|Content-Type):/im', $headerText);
        if (!$hasHeaders) {
            return [
                'sender_name'  => '',
                'sender_email' => '',
                'reply_to'     => '',
                'return_path'  => '',
                'subject'      => '',
                'date'         => '',
                'auth_results' => '',
                'headers'      => [],
                'attachments'  => [],
                'body'         => trim($rawEml),
            ];
        }

        $headers = $this->parseHeadersBlock($headerText);
        $fromRaw = $headers['from'] ?? '';
        [$senderName, $senderEmail] = $this->extractNameAndEmail($fromRaw);
        [, $replyTo] = $this->extractNameAndEmail($headers['reply-to'] ?? '');
        [, $returnPath] = $this->extractNameAndEmail($headers['return-path'] ?? '');

        $subject = $this->decodeMimeHeader($headers['subject'] ?? '');
        $authResults = trim(($headers['authentication-results'] ?? '') . ' ' . ($headers['received-spf'] ?? ''));

        $plainParts = [];
        $htmlParts = [];
        $attachments = [];

        $this->walkMimePart($headers, $bodyRaw, $plainParts, $htmlParts, $attachments, 0);

        $body = trim(implode("\n\n", $plainParts));
        if ($body === '' && !empty($htmlParts)) {
            $htmlJoined = implode("\n", $htmlParts);
            // Extract href links so hidden URLs in <a href="..."> aren't lost when stripping tags
            $htmlWithLinks = preg_replace('/<a[^>]+href=["\'](https?:\/\/[^"\']+)["\'][^>]*>(.*?)<\/a>/is', '$2 ($1)', $htmlJoined);
            $body = trim(html_entity_decode(strip_tags((string)$htmlWithLinks), ENT_QUOTES | ENT_HTML5, 'UTF-8'));
        }
        if ($body === '') {
            $body = trim($bodyRaw);
        }

        return [
            'sender_name'  => $senderName,
            'sender_email' => $senderEmail,
            'reply_to'     => $replyTo,
            'return_path'  => $returnPath,
            'subject'      => $subject,
            'date'         => $headers['date'] ?? '',
            'auth_results' => $authResults,
            'headers'      => $headers,
            'attachments'  => $attachments,
            'body'         => $body,
        ];
    }

    private function walkMimePart(array $headers, string $body, array &$plainParts, array &$htmlParts, array &$attachments, int $depth): void
    {
        if ($depth > 6) {
            return;
        }
        $contentType = $headers['content-type'] ?? 'text/plain';
        $disposition = strtolower($headers['content-disposition'] ?? '');
        $encoding    = strtolower(trim($headers['content-transfer-encoding'] ?? ''));

        if (preg_match('/boundary=["\']?([^"\';\s]+)["\']?/i', $contentType, $bm)) {
            $boundary = $bm[1];
            $chunks = explode('--' . $boundary, $body);
            foreach ($chunks as $chunk) {
                $chunk = ltrim($chunk, "\r\n");
                if ($chunk === '' || str_starts_with($chunk, '--')) {
                    continue;
                }
                $subParts = explode("\n\n", $chunk, 2);
                if (count($subParts) < 2) {
                    continue;
                }
                $subHeaders = $this->parseHeadersBlock($subParts[0]);
                $this->walkMimePart($subHeaders, $subParts[1], $plainParts, $htmlParts, $attachments, $depth + 1);
            }
            return;
        }

        // Check attachment metadata (NEVER write or execute attachment)
        $filename = '';
        if (preg_match('/filename\*?=(?:UTF-8\'\')?["\']?([^"\';\n]+)["\']?/i', $disposition . '; ' . $contentType, $fm)) {
            $filename = $this->decodeMimeHeader(trim($fm[1]));
        }
        if ($filename !== '' || str_contains($disposition, 'attachment')) {
            $mime = trim(explode(';', $contentType)[0]);
            $attachments[] = [
                'filename' => $filename ?: 'unnamed_attachment',
                'mime'     => strtolower($mime),
                'size'     => strlen($body),
            ];
            return;
        }

        $decoded = $this->decodeTransfer($body, $encoding);
        $mime = strtolower(trim(explode(';', $contentType)[0]));
        if ($mime === 'text/html') {
            $htmlParts[] = $decoded;
        } elseif ($mime === 'text/plain' || $mime === '') {
            $plainParts[] = $decoded;
        }
    }

    private function parseHeadersBlock(string $headerText): array
    {
        $unfolded = preg_replace('/\n[ \t]+/', ' ', $headerText);
        $headers = [];
        foreach (explode("\n", (string)$unfolded) as $line) {
            if (str_contains($line, ':')) {
                [$k, $v] = explode(':', $line, 2);
                $lk = strtolower(trim($k));
                if (isset($headers[$lk])) {
                    $headers[$lk] .= ' ; ' . trim($v);
                } else {
                    $headers[$lk] = trim($v);
                }
            }
        }
        return $headers;
    }

    private function decodeTransfer(string $body, string $encoding): string
    {
        return match ($encoding) {
            'base64'           => base64_decode(preg_replace('/\s+/', '', $body), true) ?: $body,
            'quoted-printable' => quoted_printable_decode($body),
            default            => $body,
        };
    }

    private function decodeMimeHeader(string $val): string
    {
        if (function_exists('iconv_mime_decode')) {
            $dec = @iconv_mime_decode($val, ICONV_MIME_DECODE_CONTINUE_ON_ERROR, 'UTF-8');
            if ($dec !== false) {
                return $dec;
            }
        }
        return $val;
    }

    private function extractNameAndEmail(string $raw): array
    {
        $raw = trim($raw);
        if ($raw === '') {
            return ['', ''];
        }
        if (preg_match('/^(.*?)\s*<([^>]+@[^>]+)>/', $raw, $m)) {
            return [trim($this->decodeMimeHeader($m[1]), " \"'"), strtolower(trim($m[2]))];
        }
        if (preg_match('/([a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,})/i', $raw, $m)) {
            return ['', strtolower(trim($m[1]))];
        }
        return ['', ''];
    }

    /**
     * Main email analysis pipeline (used by both Gmail auto-scan & manual scanner).
     */
    public function analyze(array $input, string $mode = 'email_manual', bool $useGeminiIfConfigured = true): array
    {
        $rawEml = trim((string)($input['raw_eml'] ?? ''));
        $attachments = is_array($input['attachments'] ?? null) ? $input['attachments'] : [];
        $receivedAt  = trim((string)($input['received_at'] ?? date('Y-m-d H:i:s')));

        if ($rawEml !== '') {
            $parsed = $this->parseMimeEmail($rawEml);
            $senderName  = trim((string)($input['sender_name'] ?? '')) ?: $parsed['sender_name'];
            $senderEmail = strtolower(trim((string)($input['sender_email'] ?? ''))) ?: $parsed['sender_email'];
            $replyTo     = strtolower(trim((string)($input['reply_to'] ?? ''))) ?: $parsed['reply_to'];
            $subject     = trim((string)($input['subject'] ?? '')) ?: $parsed['subject'];
            $authResults = trim((string)($input['auth_results'] ?? '')) ?: $parsed['auth_results'];
            $body        = trim((string)($input['body'] ?? '')) ?: $parsed['body'];
            if (empty($attachments) && !empty($parsed['attachments'])) {
                $attachments = $parsed['attachments'];
            }
            if (!empty($parsed['date']) && empty($input['received_at'])) {
                $ts = @strtotime($parsed['date']);
                if ($ts !== false) {
                    $receivedAt = date('Y-m-d H:i:s', $ts);
                }
            }
        } else {
            $senderName  = trim((string)($input['sender_name'] ?? ''));
            $senderEmail = strtolower(trim((string)($input['sender_email'] ?? '')));
            $replyTo     = strtolower(trim((string)($input['reply_to'] ?? '')));
            $subject     = trim((string)($input['subject'] ?? ''));
            $authResults = trim((string)($input['auth_results'] ?? ''));
            $body        = trim((string)($input['body'] ?? ''));
        }

        if ($senderEmail !== '' && str_contains($senderEmail, '<')) {
            [$sn, $se] = $this->extractNameAndEmail($senderEmail);
            if ($senderName === '') {
                $senderName = $sn;
            }
            $senderEmail = $se ?: $senderEmail;
        }

        $senderDomain = $this->emailDomain($senderEmail);
        $replyDomain  = $this->emailDomain($replyTo);
        $combinedText = strtolower(trim($senderName . ' ' . $subject . ' ' . $body));

        $evidence = [];
        $categoryScores = [
            'digital_arrest' => 0,
            'kyc_phishing'   => 0,
            'phishing'       => 0,
            'wire_fraud'     => 0,
            'fake_trading'   => 0,
            'job_scam'       => 0,
            'upi_fraud'      => 0,
            'ecommerce_scam' => 0,
        ];

        // 1. SPF / DKIM / DMARC Authentication parsing
        $authSummary = $this->parseAuthResults($authResults);
        foreach (['spf', 'dkim', 'dmarc'] as $proto) {
            $st = $authSummary[$proto];
            if (in_array($st, ['fail', 'softfail', 'permerror', 'temperror'], true)) {
                $evidence[] = RiskScoringService::evidence(
                    "email_auth_{$proto}_fail",
                    'email_authentication',
                    'High',
                    strtoupper($proto) . " Authentication Failed ({$st})",
                    strtoupper($proto) . " reported '{$st}', indicating the sender domain may be forged or unauthorized.",
                    32,
                    'local_engine',
                    $senderEmail ?: $senderDomain,
                    'email_auth'
                );
                $categoryScores['phishing'] += 30;
            }
        }
        if ($authSummary['spf'] === 'pass' && $authSummary['dkim'] === 'pass') {
            $evidence[] = RiskScoringService::evidence(
                'email_auth_pass_caveat',
                'email_authentication',
                'Info',
                'SPF & DKIM Passed (Does Not Guarantee Safety)',
                'SPF and DKIM passed for the sending domain. Note: Attackers can register lookalike domains or compromise legitimate accounts with valid SPF/DKIM, so passing authentication never proves an email is safe.',
                0,
                'local_engine',
                $senderDomain
            );
        }

        // 2. Reply-To mismatch
        if ($senderDomain !== '' && $replyDomain !== '' && $senderDomain !== $replyDomain) {
            $evidence[] = RiskScoringService::evidence(
                'email_replyto_mismatch',
                'phishing',
                'High',
                "Reply-To Domain Mismatch (@{$replyDomain} ≠ @{$senderDomain})",
                "Replies go to '@{$replyDomain}' rather than the From domain '@{$senderDomain}', a classic phishing and BEC redirection tactic.",
                25,
                'local_engine',
                $replyTo,
                'sender_spoof'
            );
            $categoryScores['phishing'] += 25;
        }

        // 3. Brand impersonation & domain spoofing
        $impersonatedBrand = null;
        if ($senderDomain !== '') {
            foreach (self::BRAND_DOMAIN_MAP as $keyword => $brandInfo) {
                if (str_contains($combinedText, $keyword) && !$this->matchesOfficialDomain($senderDomain, $brandInfo['domains'])) {
                    $impersonatedBrand = $brandInfo['label'];
                    if (in_array($senderDomain, self::FREE_WEBMAIL_DOMAINS, true)) {
                        $evidence[] = RiskScoringService::evidence(
                            'email_brand_free_webmail',
                            'phishing',
                            'Critical',
                            "Impersonates {$brandInfo['label']} Using Free Webmail (@{$senderDomain})",
                            "Email claims {$brandInfo['label']} authority from free webmail '@{$senderDomain}'. Official banks and government agencies never send notices from free webmail.",
                            45,
                            'local_engine',
                            $senderEmail,
                            'sender_spoof'
                        );
                    } else {
                        $evidence[] = RiskScoringService::evidence(
                            'email_brand_spoof_domain',
                            'phishing',
                            'Critical',
                            "Potential {$brandInfo['label']} Domain Spoofing (@{$senderDomain})",
                            "Message references {$brandInfo['label']}, but sender domain '@{$senderDomain}' is not an official domain (" . implode(', ', $brandInfo['domains']) . ").",
                            42,
                            'local_engine',
                            $senderDomain,
                            'sender_spoof'
                        );
                    }
                    $categoryScores['phishing'] += 40;
                    break;
                }
            }

            // Community threat DB check on sender domain
            $domRep = $this->intel->lookupIndicator('email_domain', $senderDomain);
            if ($domRep['found']) {
                $evidence[] = RiskScoringService::evidence(
                    'email_sender_domain_reported',
                    $domRep['primary_category'] ?: 'phishing',
                    $domRep['verification_status'] === 'verified' ? 'Critical' : 'High',
                    "Sender Domain Reported in FraudGuard DB (@{$senderDomain})",
                    "Domain '@{$senderDomain}' has {$domRep['total_reports']} report(s) ({$domRep['verified_reports']} verified).",
                    55,
                    'community_db',
                    $senderDomain
                );
            }
        }

        // 4. Suspicious attachments (inspected by filename/extension ONLY — never executed)
        $hasSuspiciousAttachments = false;
        $attachmentNames = [];
        foreach ($attachments as $att) {
            $fname = (string)($att['filename'] ?? 'attachment');
            $attachmentNames[] = $fname;
            $ext = strtolower(pathinfo($fname, PATHINFO_EXTENSION));
            if (in_array($ext, self::DANGEROUS_EXTENSIONS, true)) {
                $hasSuspiciousAttachments = true;
                $evidence[] = RiskScoringService::evidence(
                    'email_dangerous_attachment',
                    'malware',
                    'Critical',
                    "Dangerous Executable / APK Attachment ({$fname})",
                    "Attachment '{$fname}' (.{$ext}) can execute code or install spyware/banking trojans if opened. Never run executable email attachments.",
                    48,
                    'local_engine',
                    $fname
                );
            } elseif (in_array($ext, self::MACRO_EXTENSIONS, true)) {
                $hasSuspiciousAttachments = true;
                $evidence[] = RiskScoringService::evidence(
                    'email_risky_attachment',
                    'phishing',
                    'Medium',
                    "Potentially Risky Attachment Format ({$fname})",
                    "Attachment '{$fname}' (.{$ext}) may contain phishing HTML forms, macros, or password-protected malware archives.",
                    22,
                    'local_engine',
                    $fname
                );
            }
        }
        if (preg_match('/\b[\w\-]+\.(apk|exe|bat|scr|vbs|iso)\b/i', $combinedText, $attText)) {
            $hasSuspiciousAttachments = true;
            $evidence[] = RiskScoringService::evidence(
                'email_body_exec_ref',
                'malware',
                'High',
                "References Executable/APK File ({$attText[0]})",
                "Email instructs downloading or opening '{$attText[0]}', a primary vector for Indian mobile banking malware.",
                38,
                'local_engine',
                $attText[0]
            );
        }

        // 5. Extract all URLs and route EVERY URL through URLAnalyzer (skipping redirect fetch inside bulk email loop for speed unless single)
        $extractedUrls = [];
        if (preg_match_all('/https?:\/\/[^\s<>"\'\)\]]+/i', $subject . ' ' . $body, $urlMatches)) {
            $extractedUrls = array_values(array_unique(array_slice($urlMatches[0], 0, 12)));
        }
        $suspiciousUrls = [];
        $urlReports = [];
        foreach ($extractedUrls as $idx => $url) {
            $uRes = $this->urlAnalyzer->analyze($url, [
                'inspect_redirects' => false, // Avoid slow network hops per link during email parsing
                'check_external'    => ($idx < 3), // Respect API rate limits
            ]);
            $urlReports[] = [
                'url'        => $url,
                'risk_score' => $uRes['risk_score'],
                'risk_level' => $uRes['risk_level'],
                'summary'    => $uRes['summary'],
            ];
            if ($uRes['risk_score'] >= 30) {
                $suspiciousUrls[] = $url;
                $evidence[] = RiskScoringService::evidence(
                    'email_suspicious_url_' . md5($url),
                    'phishing',
                    $uRes['risk_score'] >= 60 ? 'High' : 'Medium',
                    "Suspicious Embedded Link ({$uRes['normalized_domain']} — {$uRes['risk_score']}/100)",
                    $uRes['summary'],
                    min(42, (int)round($uRes['risk_score'] * 0.55)),
                    'url_engine',
                    $url,
                    'email_urls'
                );
                $categoryScores['phishing'] += 30;
            }
        }

        // 6. Indian Fraud Pattern Rules
        $patterns = [
            ['rule' => 'pat_digital_arrest', 'cat' => 'digital_arrest', 'sev' => 'Critical', 'w' => 52, 'title' => 'Digital Arrest / Law Enforcement Extortion Pattern', 'detail' => 'Matches fake CBI/Customs/Police Digital Arrest extortion demanding escrow transfers or Skype video calls.', 'regex' => '/(digital\s*arrest|money\s*laundering|parcel\s*containing|illegal\s*passport|narcotics|skype\s*investigation|rbi\s*escrow|arrest\s*warrant)/i'],
            ['rule' => 'pat_kyc_block', 'cat' => 'kyc_phishing', 'sev' => 'High', 'w' => 42, 'title' => 'Fake KYC / Account Suspension / Utility Disconnection Threat', 'detail' => 'Matches panic-inducing KYC expiry, PAN linking, or electricity disconnection phishing.', 'regex' => '/(kyc\s*(expir|pend|updat|suspend|block)|pan\s*(card)?\s*(updat|link|block)|electricity.*disconnect|account\s*will\s*be\s*(blocked|suspended|frozen))/i'],
            ['rule' => 'pat_bec_wire', 'cat' => 'wire_fraud', 'sev' => 'High', 'w' => 42, 'title' => 'Business Email Compromise (BEC) / Urgent Wire Fraud', 'detail' => 'Requests urgent RTGS/NEFT/wire transfer or vendor bank account change under executive pressure.', 'regex' => '/(urgent\s*(rtgs|neft|wire|transfer)|confidential\s*tender|vendor\s*bank\s*(changed|updated)|managing\s*director|ceo\s*approval|process\s*payment\s*immediately)/i'],
            ['rule' => 'pat_fake_trading', 'cat' => 'fake_trading', 'sev' => 'High', 'w' => 40, 'title' => 'Fake Stock Trading / Guaranteed Returns Scheme', 'detail' => 'Promises guaranteed investment returns or demands advance tax/fee before withdrawal.', 'regex' => '/(guaranteed\s*\d+%|upper\s*circuit|institutional\s*allotment|sebi\s*vip|pre\-?ipo|advance\s*tax.*withdrawal|withdrawal\s*fee)/i'],
            ['rule' => 'pat_job_scam', 'cat' => 'job_scam', 'sev' => 'High', 'w' => 38, 'title' => 'Fake Part-Time Job / Telegram Task Scam', 'detail' => 'Matches high-pay YouTube liking, hotel rating, or prepaid Telegram task fraud.', 'regex' => '/(youtube\s*(like|subscrib)|telegram\s*task|part[\-\s]*time\s*job|earn\s*(rs\.?|₹)?\s*\d{3,5}\s*\/?\s*day|prepaid\s*task)/i'],
            ['rule' => 'pat_lottery', 'cat' => 'phishing', 'sev' => 'High', 'w' => 40, 'title' => 'Lottery / Prize Claim Advance-Fee Scam', 'detail' => 'Claims unexpected lottery, KBC prize, or inheritance requiring processing/registration fee.', 'regex' => '/(congratulations.*won|lottery\s*winner|kbc\s*prize|unclaimed\s*fund|processing\s*fee.*claim)/i'],
            ['rule' => 'pat_delivery', 'cat' => 'ecommerce_scam', 'sev' => 'Medium', 'w' => 32, 'title' => 'Fake Parcel / Customs Delivery Fee Scam', 'detail' => 'Claims parcel is held for customs clearance or address confirmation requiring payment/link click.', 'regex' => '/(parcel\s*(held|stopped|on\s*hold)|customs\s*(duty|clearance).*pay|redelivery\s*fee|india\s*post.*update\s*address)/i'],
            ['rule' => 'pat_upi_trap', 'cat' => 'upi_fraud', 'sev' => 'Critical', 'w' => 45, 'title' => 'UPI PIN / QR Receive-Money Trap', 'detail' => 'Asks user to scan QR or enter UPI PIN to receive cashback or refunds.', 'regex' => '/(scan\s*(qr|this).*receive|enter\s*(upi\s*)?pin.*receive|claim\s*cashback|upi\s*refund\s*link)/i'],
            ['rule' => 'pat_credential_otp', 'cat' => 'phishing', 'sev' => 'High', 'w' => 38, 'title' => 'Requests OTP, Password, PIN, CVV, or Banking Credentials', 'detail' => 'Legitimate banks, payment apps, and support teams never ask for OTPs, passwords, or PINs.', 'regex' => '/\b(share\s*(your\s*)?otp|enter\s*(your\s*)?(otp|upi\s*pin|cvv|atm\s*pin|netbanking\s*password)|verify\s*otp|reset\s*your\s*password\s*immediately)\b/i'],
            ['rule' => 'pat_remote_access', 'cat' => 'kyc_phishing', 'sev' => 'Critical', 'w' => 44, 'title' => 'Requests Remote Screen-Sharing Software', 'detail' => 'Instructs installing AnyDesk/TeamViewer/QuickSupport, enabling attackers to hijack banking apps.', 'regex' => '/\b(anydesk|teamviewer|quicksupport|rustdesk|screen\s*share)\b/i'],
            ['rule' => 'pat_urgency', 'cat' => 'phishing', 'sev' => 'Medium', 'w' => 15, 'title' => 'Artificial Urgency / Fear Pressure', 'detail' => 'Uses countdown threats (within 24 hours, tonight, legal action) to discourage verification.', 'regex' => '/\b(within\s*(2|12|24)\s*hours|immediate\s*action|tonight|last\s*warning|legal\s*action|account\s*terminated)\b/i'],
        ];

        foreach ($patterns as $pat) {
            if (preg_match($pat['regex'], $combinedText)) {
                $evidence[] = RiskScoringService::evidence(
                    $pat['rule'],
                    $pat['cat'],
                    $pat['sev'],
                    $pat['title'],
                    $pat['detail'],
                    $pat['w'],
                    'local_engine',
                    $subject ?: $senderEmail,
                    $pat['cat'] === 'phishing' ? null : 'pattern_' . $pat['cat']
                );
                if (isset($categoryScores[$pat['cat']])) {
                    $categoryScores[$pat['cat']] += $pat['w'];
                }
            }
        }

        // Optional Gemini AI enhancement
        $aiPowered = false;
        $aiNotes = [];
        if ($useGeminiIfConfigured) {
            $geminiRes = $this->runOptionalGemini($senderName, $senderEmail, $replyTo, $subject, $body);
            if ($geminiRes !== null) {
                $aiPowered = true;
                $aiScore = max(0, min(100, (int)($geminiRes['risk_score'] ?? 0)));
                if (!empty($geminiRes['reasons']) && is_array($geminiRes['reasons'])) {
                    foreach ($geminiRes['reasons'] as $idx => $r) {
                        if (is_string($r) && trim($r) !== '') {
                            $aiNotes[] = trim($r);
                            $evidence[] = RiskScoringService::evidence(
                                'email_gemini_' . $idx,
                                $geminiRes['category'] ?? 'phishing',
                                $aiScore >= 70 ? 'High' : ($aiScore >= 40 ? 'Medium' : 'Info'),
                                'Gemini AI Contextual Finding',
                                trim($r),
                                $idx === 0 ? (int)round($aiScore * 0.45) : 0,
                                'gemini_ai',
                                $subject ?: $senderEmail,
                                'gemini_ai'
                            );
                        }
                    }
                }
                if (!empty($geminiRes['category']) && isset($categoryScores[$geminiRes['category']])) {
                    $categoryScores[$geminiRes['category']] += 20;
                }
            }
        }

        $sufficient = ($senderEmail !== '' || $subject !== '' || $body !== '');
        $scored = $this->scorer->score($evidence, $sufficient);

        // Check whether sender is a verified official organization domain
        $isOfficialSender = false;
        if ($senderDomain !== '') {
            foreach (self::BRAND_DOMAIN_MAP as $brandInfo) {
                if ($this->matchesOfficialDomain($senderDomain, $brandInfo['domains'])) {
                    $isOfficialSender = true;
                    break;
                }
            }
        }

        // Auto-extract any UPI VPAs / deceptive handles in body
        if (preg_match_all('/\b([a-z0-9.\-_]{3,50}@[a-z0-9]{2,20})\b/i', $body, $vpaMatches)) {
            foreach (array_slice(array_unique($vpaMatches[1]), 0, 5) as $foundUpi) {
                $lowUpi = strtolower($foundUpi);
                if (!str_contains($lowUpi, '.com') && !str_contains($lowUpi, '.in') && !str_contains($lowUpi, '.org') && !str_contains($lowUpi, '.xyz')) {
                    if (preg_match('/(refund|cashback|helpline|support|kyc|prize|army|customs|escrow)/i', $lowUpi)) {
                        $evidence[] = RiskScoringService::evidence(
                            'email_scam_upi_' . md5($lowUpi),
                            'upi_fraud',
                            'High',
                            "Suspicious UPI Payment Address in Email ({$lowUpi})",
                            "Email references suspicious UPI ID '{$lowUpi}'. Never pay or enter UPI PIN to receive refunds.",
                            40,
                            'local_engine',
                            $lowUpi
                        );
                    }
                }
            }
            $scored = $this->scorer->score($evidence, $sufficient);
        }

        arsort($categoryScores);
        $topCat = array_key_first($categoryScores);
        if (($categoryScores[$topCat] ?? 0) === 0) {
            $topCat = 'phishing';
        }
        $catMeta = (defined('FRAUD_CATEGORIES') && isset(FRAUD_CATEGORIES[$topCat]))
            ? FRAUD_CATEGORIES[$topCat]
            : ['label' => ucfirst($topCat), 'icon' => 'bi-shield'];

        $score = $scored['risk_score'];
        $level = $scored['risk_level'];

        if ($sufficient && $score < 30 && !$isOfficialSender) {
            $level = 'Unverified';
        }

        if ($score >= 60) {
            $verdict  = 'FRAUD_DETECTED';
            $isFraud  = true;
            $headline = ($level === 'Critical' ? 'CRITICAL RISK' : 'HIGH RISK') . ' — Likely Phishing / Fraud Email';
            $guidance = 'Do NOT click links, open attachments, reply, or share OTP/UPI PIN. Report this email if it targeted your bank or identity.';
        } elseif ($score >= 30) {
            $verdict  = 'SUSPICIOUS';
            $isFraud  = false;
            $headline = 'SUSPICIOUS EMAIL — Verify Independently Before Acting';
            $guidance = 'Check the sender domain and links carefully. Contact the organization only through its official app or website.';
        } elseif ($level === 'Unverified') {
            $verdict  = 'UNVERIFIED';
            $isFraud  = false;
            $headline = 'Unverified Sender — Exercise Caution (No Threat Signatures Triggered)';
            $guidance = 'No known phishing signatures triggered, but sender is not a verified official bank/govt domain. Stay cautious with links or payment requests.';
        } else {
            $verdict  = 'SAFE';
            $isFraud  = false;
            $headline = 'Low Risk — Verified Official Domain';
            $guidance = 'Sender matches a recognized official domain and no phishing signatures were triggered.';
        }

        $redFlags = array_values(array_map(
            fn($e) => $e['title'] . ': ' . $e['detail'],
            array_filter($scored['evidence'], fn($e) => ($e['weight'] ?? 0) > 0)
        ));

        return [
            'detection_type'             => $mode,
            'input_reference'            => trim(($senderEmail ?: 'unknown-sender') . ' | ' . ($subject ?: '(No Subject)')),
            'verdict'                    => $verdict,
            'is_fraud'                   => $isFraud,
            'risk_score'                 => $score,
            'risk_level'                 => $level,
            'classification'             => $scored['classification'],
            'severity'                   => $level === 'Inconclusive' ? 'Low' : $level,
            'category'                   => $topCat,
            'category_meta'              => $catMeta,
            'headline'                   => $headline,
            'guidance'                   => $guidance,
            'recommended_action'         => $guidance,
            'sender_name'                => $senderName,
            'sender_email'               => $senderEmail,
            'sender_domain'              => $senderDomain,
            'reply_to'                   => $replyTo,
            'subject'                    => $subject,
            'received_at'                => $receivedAt,
            'auth'                       => $authSummary,
            'impersonated_brand'         => $impersonatedBrand,
            'attachments'                => $attachments,
            'has_suspicious_attachments' => $hasSuspiciousAttachments,
            'attachment_names'           => $attachmentNames,
            'extracted_urls'             => $extractedUrls,
            'suspicious_urls'            => array_values(array_unique($suspiciousUrls)),
            'url_reports'                => $urlReports,
            'red_flags'                  => $redFlags,
            'findings'                   => $redFlags,
            'evidence'                   => $scored['evidence'],
            'ai_powered'                 => $aiPowered,
            'ai_notes'                   => $aiNotes,
            'external_reputation_status' => ['status' => $aiPowered ? 'gemini_active' : 'local_only'],
            'summary'                    => "{$headline} (Score: {$score}/100). Sender: " . ($senderEmail ?: 'Unknown'),
            'disclaimer'                 => $scored['disclaimer'],
            'analyzed_at'                => date('Y-m-d H:i:s'),
        ];
    }

    private function parseAuthResults(string $raw): array
    {
        $low = strtolower($raw);
        $res = ['spf' => 'not_present', 'dkim' => 'not_present', 'dmarc' => 'not_present'];
        foreach (['spf', 'dkim', 'dmarc'] as $p) {
            if (preg_match('/\b' . $p . '=(pass|fail|softfail|neutral|none|permerror|temperror)\b/', $low, $m)) {
                $res[$p] = $m[1];
            }
        }
        if ($res['spf'] === 'not_present' && preg_match('/received-spf:\s*(pass|fail|softfail|neutral|none)/i', $low, $m)) {
            $res['spf'] = strtolower($m[1]);
        }
        return $res;
    }

    private function runOptionalGemini(string $senderName, string $senderEmail, string $replyTo, string $subject, string $body): ?array
    {
        $apiKey = $this->intel->getSetting('gemini_api_key', 'GEMINI_API_KEY');
        if ($apiKey === '' || !function_exists('curl_init')) {
            return null;
        }
        $prompt = "You are a cybersecurity email fraud analyst protecting Indian users. Analyze this email and return ONLY JSON with keys: "
            . "is_fraud (boolean), risk_score (integer 0-100), category (one of: phishing, kyc_phishing, digital_arrest, wire_fraud, fake_trading, job_scam, upi_fraud, ecommerce_scam, other), "
            . "reasons (array of 1-3 concise strings).\n\n"
            . "Sender Name: " . ($senderName ?: 'N/A') . "\n"
            . "Sender Email: " . ($senderEmail ?: 'N/A') . "\n"
            . "Reply-To: " . ($replyTo ?: 'N/A') . "\n"
            . "Subject: " . ($subject ?: 'N/A') . "\n"
            . "Body:\n" . mb_substr($body, 0, 2200);

        $endpoint = 'https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=' . urlencode($apiKey);
        $ch = curl_init($endpoint);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_POST           => true,
            CURLOPT_HTTPHEADER     => ['Content-Type: application/json'],
            CURLOPT_POSTFIELDS     => json_encode([
                'contents'         => [['parts' => [['text' => $prompt]]]],
                'generationConfig' => ['temperature' => 0.1, 'responseMimeType' => 'application/json'],
            ]),
            CURLOPT_TIMEOUT        => 12,
            CURLOPT_SSL_VERIFYPEER => true,
        ]);
        $resp = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($code !== 200 || !$resp) {
            return null;
        }
        $json = json_decode($resp, true);
        $text = $json['candidates'][0]['content']['parts'][0]['text'] ?? '';
        $ai = json_decode((string)$text, true);
        return is_array($ai) ? $ai : null;
    }

    private function emailDomain(string $email): string
    {
        $pos = strrpos($email, '@');
        return $pos !== false ? strtolower(trim(substr($email, $pos + 1))) : '';
    }

    private function matchesOfficialDomain(string $host, array $officialDomains): bool
    {
        $host = strtolower($host);
        foreach ($officialDomains as $dom) {
            if ($host === $dom || str_ends_with($host, '.' . $dom)) {
                return true;
            }
        }
        return false;
    }
}
