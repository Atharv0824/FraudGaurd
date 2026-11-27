<?php
namespace FraudGuard\Engine;

use PDO;

/**
 * URL and Website Fraud Analyzer
 * - Local lexical, structural, lookalike-brand, port, HTTPS, and parameter analysis
 * - SSRF-safe server-side redirect chain inspection (validates every hop against private/reserved IPs)
 * - Community fraud_indicators DB lookup
 * - External VirusTotal v3 & Google Safe Browsing v4 lookup (via ThreatIntelligenceService)
 */
class URLAnalyzer
{
    private PDO $pdo;
    private ThreatIntelligenceService $intel;
    private RiskScoringService $scorer;

    private const SUSPICIOUS_TLDS = [
        'xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'gq', 'click', 'buzz',
        'loan', 'work', 'vip', 'icu', 'info', 'club', 'online', 'site', 'live', 'cc', 'cam', 'rest', 'monster'
    ];

    private const URL_SHORTENERS = [
        'bit.ly', 'tinyurl.com', 't.co', 'rb.gy', 'cutt.ly', 'shorturl.at',
        'is.gd', 'ow.ly', 'tiny.cc', 'goo.gl', 'buff.ly', 'rebrand.ly', 'short.io', 'clck.ru'
    ];

    private const BRAND_DOMAINS = [
        'sbi'        => ['label' => 'State Bank of India (SBI)', 'domains' => ['sbi.co.in', 'onlinesbi.sbi', 'sbi.co', 'sbicard.com']],
        'hdfc'       => ['label' => 'HDFC Bank', 'domains' => ['hdfcbank.com', 'hdfcbank.net', 'hdfc.com']],
        'icici'      => ['label' => 'ICICI Bank', 'domains' => ['icicibank.com']],
        'axis'       => ['label' => 'Axis Bank', 'domains' => ['axisbank.com']],
        'kotak'      => ['label' => 'Kotak Mahindra Bank', 'domains' => ['kotak.com']],
        'pnb'        => ['label' => 'Punjab National Bank', 'domains' => ['pnbindia.in', 'netpnb.com']],
        'rbi'        => ['label' => 'Reserve Bank of India (RBI)', 'domains' => ['rbi.org.in']],
        'sebi'       => ['label' => 'SEBI', 'domains' => ['sebi.gov.in']],
        'npci'       => ['label' => 'NPCI / BHIM', 'domains' => ['npci.org.in', 'bhimupi.org.in']],
        'paytm'      => ['label' => 'Paytm', 'domains' => ['paytm.com', 'paytmbank.com']],
        'phonepe'    => ['label' => 'PhonePe', 'domains' => ['phonepe.com']],
        'gpay'       => ['label' => 'Google Pay', 'domains' => ['pay.google.com', 'google.com']],
        'amazon'     => ['label' => 'Amazon', 'domains' => ['amazon.in', 'amazon.com']],
        'flipkart'   => ['label' => 'Flipkart', 'domains' => ['flipkart.com']],
        'incometax'  => ['label' => 'Income Tax India', 'domains' => ['incometax.gov.in', 'incometaxindia.gov.in']],
        'cybercrime' => ['label' => 'National Cyber Crime Portal', 'domains' => ['cybercrime.gov.in']],
        'irctc'      => ['label' => 'IRCTC', 'domains' => ['irctc.co.in']],
        'uidai'      => ['label' => 'UIDAI / Aadhaar', 'domains' => ['uidai.gov.in']],
        'epfo'       => ['label' => 'EPFO India', 'domains' => ['epfindia.gov.in']],
    ];

    public function __construct(PDO $pdo, ThreatIntelligenceService $intel, RiskScoringService $scorer)
    {
        $this->pdo = $pdo;
        $this->intel = $intel;
        $this->scorer = $scorer;
    }

    public function analyze(string $rawUrl, array $options = []): array
    {
        $submittedUrl = trim($rawUrl);
        $inspectRedirects = $options['inspect_redirects'] ?? true;
        $checkExternal    = $options['check_external'] ?? true;

        if ($submittedUrl === '') {
            return $this->invalidResult($submittedUrl, 'Please provide a URL to investigate.');
        }

        // Prepend http:// only if user pasted bare domain like "sbi-kyc.xyz/login"
        $normalizedUrl = $submittedUrl;
        if (!preg_match('/^[a-z][a-z0-9+\-.]*:\/\//i', $normalizedUrl)) {
            $normalizedUrl = 'http://' . $normalizedUrl;
        }

        $parts = @parse_url($normalizedUrl);
        if (!is_array($parts) || empty($parts['host']) || !filter_var($normalizedUrl, FILTER_VALIDATE_URL)) {
            return $this->invalidResult($submittedUrl, 'Invalid URL syntax. Could not parse scheme and hostname.');
        }

        $scheme = strtolower($parts['scheme'] ?? '');
        if (!in_array($scheme, ['http', 'https'], true)) {
            return $this->invalidResult($submittedUrl, "Unsupported URL scheme '{$scheme}'. Only HTTP and HTTPS web URLs can be analyzed.");
        }

        $host = strtolower(trim($parts['host'], '[]'));
        $normDomain = preg_replace('/^www\./', '', $host);
        $port = $parts['port'] ?? null;
        $path = $parts['path'] ?? '/';
        $query = $parts['query'] ?? '';

        $evidence = [];
        $localIndicators = [];

        // 1. HTTPS note (never treated as proof of safety)
        $isHttps = ($scheme === 'https');
        if (!$isHttps) {
            $w = 15;
            $ev = RiskScoringService::evidence(
                'url_no_https',
                'transport_security',
                'Medium',
                'Unencrypted HTTP Connection',
                'This URL uses plain HTTP without TLS encryption. Credentials or payment details entered here can be intercepted in transit.',
                $w,
                'local_engine',
                $normalizedUrl,
                'url_transport'
            );
            $evidence[] = $ev;
            $localIndicators[] = $ev['title'];
        } else {
            $evidence[] = RiskScoringService::evidence(
                'url_https_present',
                'transport_security',
                'Info',
                'HTTPS Transport Present (Not Proof of Legitimacy)',
                'The URL uses HTTPS encryption. Note: attackers routinely obtain free SSL certificates for phishing domains; HTTPS alone never proves a website is legitimate.',
                0,
                'local_engine',
                $normalizedUrl
            );
        }

        // 2. Raw IP address URL
        if (filter_var($host, FILTER_VALIDATE_IP)) {
            $ev = RiskScoringService::evidence(
                'url_raw_ip',
                'phishing',
                'High',
                'Direct IP Address Hostname',
                "The URL points directly to raw IP address ({$host}) instead of a registered domain name, a common tactic in malware distribution and phishing.",
                38,
                'local_engine',
                $host,
                'url_host'
            );
            $evidence[] = $ev;
            $localIndicators[] = $ev['title'];
        }

        // 3. Unusual ports
        if ($port !== null && !in_array((int)$port, [80, 443], true)) {
            $ev = RiskScoringService::evidence(
                'url_unusual_port',
                'infrastructure',
                'Medium',
                "Unusual Network Port (:{$port})",
                "Standard websites serve over port 80 or 443. Non-standard port :{$port} is frequently used by temporary phishing kits or command servers.",
                20,
                'local_engine',
                "{$host}:{$port}"
            );
            $evidence[] = $ev;
            $localIndicators[] = $ev['title'];
        }

        // 4. Suspicious characters / userinfo @ trick / Punycode IDN
        if (!empty($parts['user']) || str_contains($normalizedUrl, '@')) {
            $ev = RiskScoringService::evidence(
                'url_userinfo_at',
                'phishing',
                'High',
                'Credential/Userinfo "@" Obfuscation in URL',
                'The URL contains an "@" symbol before the host, a deceptive technique to make a fake destination look like a trusted domain.',
                35,
                'local_engine',
                $normalizedUrl
            );
            $evidence[] = $ev;
            $localIndicators[] = $ev['title'];
        }

        if (str_contains($host, 'xn--')) {
            $ev = RiskScoringService::evidence(
                'url_punycode_idn',
                'phishing',
                'High',
                'Internationalized Punycode (IDN Homograph Risk)',
                "Hostname '{$host}' contains Punycode (xn--), which can mimic legitimate Latin brand characters visually.",
                30,
                'local_engine',
                $host
            );
            $evidence[] = $ev;
            $localIndicators[] = $ev['title'];
        }

        // 5. Subdomain depth & misleading subdomain nesting
        $labels = array_values(array_filter(explode('.', $normDomain), fn($p) => $p !== ''));
        if (count($labels) >= 4 && !filter_var($host, FILTER_VALIDATE_IP)) {
            $ev = RiskScoringService::evidence(
                'url_deep_subdomains',
                'phishing',
                'Medium',
                'Excessive / Misleading Subdomain Structure',
                "Hostname '{$host}' has " . count($labels) . " domain levels. Phishers often prepend trusted brand names as subdomains before an unrelated root domain.",
                18,
                'local_engine',
                $host,
                'url_host'
            );
            $evidence[] = $ev;
            $localIndicators[] = $ev['title'];
        }

        // 6. High-risk TLD
        $tld = str_contains($host, '.') ? substr($host, strrpos($host, '.') + 1) : '';
        if ($tld !== '' && in_array($tld, self::SUSPICIOUS_TLDS, true)) {
            $ev = RiskScoringService::evidence(
                'url_suspicious_tld',
                'phishing',
                'High',
                "High-Risk Top-Level Domain (.{$tld})",
                "Domain '{$host}' uses .{$tld}, a low-cost TLD heavily abused in disposable Indian KYC/banking phishing campaigns.",
                28,
                'local_engine',
                $host,
                'url_domain_rep'
            );
            $evidence[] = $ev;
            $localIndicators[] = $ev['title'];
        }

        // 7. URL shortener
        $isShortener = in_array($normDomain, self::URL_SHORTENERS, true);
        if ($isShortener) {
            $ev = RiskScoringService::evidence(
                'url_shortener',
                'obfuscation',
                'Medium',
                "URL Shortener Used ({$normDomain})",
                "Shortened URLs hide the actual destination website until followed, preventing users from verifying the domain beforehand.",
                22,
                'local_engine',
                $normDomain
            );
            $evidence[] = $ev;
            $localIndicators[] = $ev['title'];
        }

        // 8. Brand impersonation & lookalike detection
        $matchedOfficial = false;
        foreach (self::BRAND_DOMAINS as $brandKey => $brandInfo) {
            if ($this->matchesAnyDomain($host, $brandInfo['domains'])) {
                $matchedOfficial = true;
                break;
            }
        }

        if (!$matchedOfficial) {
            foreach (self::BRAND_DOMAINS as $brandKey => $brandInfo) {
                if (str_contains($normDomain, $brandKey) || str_contains(strtolower($path), $brandKey)) {
                    $ev = RiskScoringService::evidence(
                        'url_brand_lookalike_' . $brandKey,
                        'phishing',
                        'High',
                        "Potential {$brandInfo['label']} Impersonation",
                        "The URL references '{$brandKey}' ({$brandInfo['label']}) but is NOT hosted on an official domain (" . implode(', ', $brandInfo['domains']) . ").",
                        36,
                        'local_engine',
                        $host,
                        'url_brand'
                    );
                    $evidence[] = $ev;
                    $localIndicators[] = $ev['title'];
                    break;
                }
                // Check Levenshtein similarity against official root domains (typosquatting)
                $mainLabel = $labels[max(0, count($labels) - 2)] ?? '';
                foreach ($brandInfo['domains'] as $officialDom) {
                    $offRoot = explode('.', $officialDom)[0];
                    if (strlen($mainLabel) >= 4 && strlen($offRoot) >= 4 && $mainLabel !== $offRoot) {
                        $dist = levenshtein($mainLabel, $offRoot);
                        if ($dist === 1) {
                            $ev = RiskScoringService::evidence(
                                'url_typosquat_' . $brandKey,
                                'phishing',
                                'High',
                                "Possible Typosquatting of {$brandInfo['label']} ({$officialDom})",
                                "Domain label '{$mainLabel}' is within 1 character edit of official domain '{$officialDom}'.",
                                35,
                                'local_engine',
                                $host,
                                'url_brand'
                            );
                            $evidence[] = $ev;
                            $localIndicators[] = $ev['title'];
                            break 2;
                        }
                    }
                }
            }
        }

        // 9. Suspicious phishing keywords in host/path (handles hyphenated or concatenated words)
        if (!$matchedOfficial && preg_match('/(kyc|pan[\-_]?update|aadhaar|echallan|parivahan|discom|bijli|netbank|verify|login|signin|refund|cashback|reward|claim|unlock|suspend|wallet[\-_]?connect)/i', $host . $path, $kwm)) {
            $ev = RiskScoringService::evidence(
                'url_phish_keywords',
                'kyc_phishing',
                'Medium',
                "Phishing / Credential Keywords in URL ('{$kwm[1]}')",
                "URL path or domain contains sensitive action keywords ('{$kwm[1]}') frequently seen in credential-harvesting and fake KYC/challan links.",
                26,
                'local_engine',
                $normalizedUrl,
                'url_lexical'
            );
            $evidence[] = $ev;
            $localIndicators[] = $ev['title'];
        }

        // 9b. Disposable free hosting / tunneling platforms abused for zero-cost phishing kits
        $freeHostPatterns = [
            'ngrok-free.app', 'ngrok.io', 'trycloudflare.com', 'serveo.net', 'duckdns.org',
            '000webhostapp.com', 'sites.google.com', 'blogspot.com', 'wixsite.com',
            'firebaseapp.com', 'web.app', 'pages.dev', 'vercel.app', 'netlify.app', 'github.io'
        ];
        if (!$matchedOfficial) {
            foreach ($freeHostPatterns as $fh) {
                if ($normDomain === $fh || str_ends_with($normDomain, '.' . $fh)) {
                    $ev = RiskScoringService::evidence(
                        'url_disposable_hosting',
                        'phishing',
                        'High',
                        "Hosted on Free / Disposable Hosting Platform ({$fh})",
                        "Legitimate banks, UPI apps, and government agencies never host login or payment portals on free platforms like '{$fh}'.",
                        34,
                        'local_engine',
                        $normDomain,
                        'url_domain_rep'
                    );
                    $evidence[] = $ev;
                    $localIndicators[] = $ev['title'];
                    break;
                }
            }
        }

        // 9c. Excessive hyphens in domain label (e.g. sbi-kyc-update-portal.com)
        if (!$matchedOfficial && substr_count($normDomain, '-') >= 2) {
            $ev = RiskScoringService::evidence(
                'url_excessive_hyphens',
                'phishing',
                'Medium',
                'Multi-Hyphen Deceptive Domain Structure',
                "Domain '{$normDomain}' contains multiple hyphens, commonly used to imitate multi-word official banking portals.",
                20,
                'local_engine',
                $normDomain,
                'url_lexical'
            );
            $evidence[] = $ev;
            $localIndicators[] = $ev['title'];
        }

        // 10. Dangerous file download (.apk / .exe)
        if (preg_match('/\.(apk|exe|bat|scr|msi|vbs|ps1)(\?|$)/i', $path, $extM)) {
            $ev = RiskScoringService::evidence(
                'url_dangerous_payload',
                'malware',
                'Critical',
                "Direct Executable/APK Download Link (.{$extM[1]})",
                "URL links directly to an installable .{$extM[1]} file. Sideloaded APKs/EXEs from links are a primary vector for Indian banking trojans.",
                45,
                'local_engine',
                $normalizedUrl
            );
            $evidence[] = $ev;
            $localIndicators[] = $ev['title'];
        }

        // 11. Suspicious query parameters or embedded redirect links
        if ($query !== '' && preg_match('/(redirect=|next=|return_url=|continue=|dest=|goto=|target=|url=|link=|to=|token=|otp=|upi:\/\/|https?:\/\/|https?%3A%2F%2F)/i', $query, $qm)) {
            $hasEmbeddedLink = (bool)preg_match('/(https?:\/\/|https?%3A%2F%2F|redirect=|next=|return_url=|dest=|goto=|target=|url=|link=|upi:\/\/)/i', $query);
            $ev = RiskScoringService::evidence(
                'url_suspicious_query',
                'phishing',
                $hasEmbeddedLink ? 'High' : 'Medium',
                $hasEmbeddedLink ? "Embedded Redirect / Secondary Link in Query ({$qm[1]})" : "Suspicious Query Parameter ({$qm[1]})",
                $hasEmbeddedLink
                    ? "Query string carries a redirect or secondary link ('{$qm[1]}'), which can route you away to a different external destination."
                    : "Query string contains sensitive parameter '{$qm[1]}' that can mask open redirects or token capture.",
                $hasEmbeddedLink ? 32 : 14,
                'local_engine',
                $query,
                'url_lexical'
            );
            $evidence[] = $ev;
            $localIndicators[] = $ev['title'];
        }

        // 12. Community database lookup
        $community = $this->intel->lookupIndicator('url', $normDomain);
        $incidentMentions = $this->intel->searchIncidentMentions($normDomain);
        if ($community['found']) {
            $sev = $community['verification_status'] === 'verified' ? 'Critical' : ($community['total_reports'] >= 2 ? 'High' : 'Medium');
            $wt  = $community['verification_status'] === 'verified' ? 50 : 30;
            $evidence[] = RiskScoringService::evidence(
                'url_community_db',
                $community['primary_category'] ?: 'phishing',
                $sev,
                'Previously Reported in FraudGuard Threat Database',
                "Domain '{$normDomain}' has {$community['total_reports']} report(s) ({$community['verified_reports']} admin-verified). Status: {$community['verification_status']}.",
                $wt,
                'community_db',
                $normDomain
            );
        } elseif (!empty($incidentMentions)) {
            $refs = implode(', ', array_column($incidentMentions, 'reference_id'));
            $evidence[] = RiskScoringService::evidence(
                'url_incident_mention',
                'phishing',
                'High',
                'Domain Referenced in Filed Fraud Incidents',
                "Domain '{$normDomain}' appears in existing SOC incident dockets: {$refs}.",
                35,
                'community_db',
                $normDomain
            );
        }

        // 13. SSRF-Safe Redirect Chain Analysis
        $redirectResult = [
            'checked'       => false,
            'blocked_ssrf'  => false,
            'chain'         => [],
            'final_url'     => $normalizedUrl,
            'hops'          => 0,
            'error'         => null,
        ];
        if ($inspectRedirects) {
            $maxHops = isset($options['max_redirect_hops']) ? (int)$options['max_redirect_hops'] : 4;
            $redirectResult = $this->inspectRedirectsSafely($normalizedUrl, $maxHops);
            if ($redirectResult['blocked_ssrf']) {
                $evidence[] = RiskScoringService::evidence(
                    'url_ssrf_blocked',
                    'infrastructure',
                    'High',
                    'Redirect / Target Blocked by SSRF Network Policy',
                    $redirectResult['error'] ?? 'Destination resolved to private, loopback, link-local, or reserved IP space.',
                    35,
                    'local_engine',
                    $redirectResult['final_url'] ?? $normalizedUrl
                );
            } elseif ($redirectResult['hops'] > 0) {
                $finalHost = strtolower(preg_replace('/^www\./', '', (string)(parse_url($redirectResult['final_url'], PHP_URL_HOST) ?? '')));
                if ($finalHost !== '' && $finalHost !== $normDomain) {
                    $evidence[] = RiskScoringService::evidence(
                        'url_cross_domain_redirect',
                        'obfuscation',
                        'Medium',
                        "Cross-Domain Redirect Detected ({$redirectResult['hops']} hop(s))",
                        "URL redirects from '{$normDomain}' to a different destination domain '{$finalHost}'.",
                        $isShortener ? 15 : 22,
                        'local_engine',
                        $redirectResult['final_url']
                    );
                    // Also check final domain against community DB
                    $finalComm = $this->intel->lookupIndicator('url', $finalHost);
                    if ($finalComm['found']) {
                        $evidence[] = RiskScoringService::evidence(
                            'url_redirect_target_reported',
                            'phishing',
                            'Critical',
                            "Redirect Destination Flagged in Threat DB ({$finalHost})",
                            "Final redirect target '{$finalHost}' has {$finalComm['total_reports']} fraud report(s) ({$finalComm['verified_reports']} verified).",
                            45,
                            'community_db',
                            $finalHost
                        );
                    }
                }
            }
        }

        // 14. External Reputation APIs (VirusTotal + Safe Browsing)
        $externalRep = [
            'summary'   => 'skipped',
            'providers' => [],
        ];
        if ($checkExternal) {
            $externalRep = $this->intel->checkUrlExternalReputation($normalizedUrl);
            foreach ($externalRep['providers'] as $provKey => $prov) {
                if (!empty($prov['malicious'])) {
                    $evidence[] = RiskScoringService::evidence(
                        'url_ext_' . $provKey,
                        'malware',
                        'Critical',
                        "{$prov['provider']}: Malicious Threat Flagged",
                        $prov['message'],
                        65,
                        $provKey,
                        $normalizedUrl
                    );
                } elseif (!empty($prov['suspicious'])) {
                    $evidence[] = RiskScoringService::evidence(
                        'url_ext_susp_' . $provKey,
                        'phishing',
                        'High',
                        "{$prov['provider']}: Suspicious Verdict",
                        $prov['message'],
                        40,
                        $provKey,
                        $normalizedUrl
                    );
                }
            }
        }

        $scored = $this->scorer->score($evidence, true);

        // Only official recognized domains get a green Low Risk badge; unknown domains get Unverified
        if (!$matchedOfficial && $scored['risk_score'] < 30 && !$community['found'] && empty($incidentMentions)) {
            $scored['risk_level'] = 'Unverified';
            $scored['classification'] = 'unverified_domain';
        }

        $recommended = match ($scored['risk_level']) {
            'Critical' => 'Do NOT open this link or enter credentials/OTP. Block the domain and report it immediately via FraudGuard.',
            'High'     => 'Avoid visiting this URL. Verify the service independently by typing the official website address directly into your browser.',
            'Medium'   => 'Proceed with extreme caution. Inspect the domain spelling carefully and never submit banking details or install files.',
            'Unverified' => 'This domain is not on FraudGuard\'s verified official whitelist and has no prior reports yet. Verify the exact domain before signing in or paying.',
            default    => 'Recognized official domain with no high-risk phishing indicators.',
        };

        return [
            'detection_type'             => 'url',
            'input_reference'            => $submittedUrl,
            'normalized_url'             => $normalizedUrl,
            'normalized_domain'          => $normDomain,
            'is_https'                   => $isHttps,
            'is_official_brand_domain'   => $matchedOfficial,
            'risk_score'                 => $scored['risk_score'],
            'risk_level'                 => $scored['risk_level'],
            'classification'             => $scored['classification'],
            'findings'                   => array_map(fn($e) => $e['title'] . ': ' . $e['detail'], $scored['evidence']),
            'local_indicators'           => $localIndicators,
            'evidence'                   => $scored['evidence'],
            'community_report'           => $community,
            'incident_mentions'          => $incidentMentions,
            'redirect_analysis'          => $redirectResult,
            'external_reputation_status' => $externalRep,
            'recommended_action'         => $recommended,
            'summary'                    => $this->buildSummaryText($normDomain, $scored['risk_level'], $scored['risk_score'], $externalRep['summary']),
            'disclaimer'                 => $scored['disclaimer'],
            'analyzed_at'                => date('Y-m-d H:i:s'),
        ];
    }

    /**
     * SSRF-Safe manual redirect tracer (validates initial URL and every Location hop).
     */
    private function inspectRedirectsSafely(string $startUrl, int $maxHops = 5): array
    {
        $chain = [];
        $currentUrl = $startUrl;

        if (!function_exists('curl_init')) {
            return [
                'checked'      => false,
                'blocked_ssrf' => false,
                'chain'        => [],
                'final_url'    => $startUrl,
                'hops'         => 0,
                'error'        => 'PHP cURL extension unavailable for redirect inspection.',
            ];
        }

        $startedAt = microtime(true);
        for ($hop = 0; $hop <= $maxHops; $hop++) {
            if ($hop > 0 && (microtime(true) - $startedAt) >= 6.0) {
                break;
            }
            $ssrfCheck = fg_validate_url_for_ssrf($currentUrl);
            if (!$ssrfCheck['safe']) {
                return [
                    'checked'      => true,
                    'blocked_ssrf' => true,
                    'chain'        => $chain,
                    'final_url'    => $currentUrl,
                    'hops'         => $hop,
                    'error'        => $ssrfCheck['reason'],
                ];
            }

            $ch = curl_init($currentUrl);
            $headers = [];
            curl_setopt_array($ch, [
                CURLOPT_NOBODY         => true,
                CURLOPT_FOLLOWLOCATION => false, // Strictly manual hop validation
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_HEADER         => true,
                CURLOPT_TIMEOUT        => 3,
                CURLOPT_CONNECTTIMEOUT => 2,
                CURLOPT_SSL_VERIFYPEER => true,
                CURLOPT_USERAGENT      => 'FraudGuard-URLInspector/2.0',
                CURLOPT_HEADERFUNCTION => function ($curl, $headerLine) use (&$headers) {
                    $len = strlen($headerLine);
                    $parts = explode(':', $headerLine, 2);
                    if (count($parts) === 2) {
                        $headers[strtolower(trim($parts[0]))] = trim($parts[1]);
                    }
                    return $len;
                },
            ]);
            curl_exec($ch);
            $statusCode = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
            $err = curl_error($ch);
            curl_close($ch);

            $chain[] = [
                'hop'         => $hop,
                'url'         => $currentUrl,
                'status_code' => $statusCode,
                'resolved_ip' => $ssrfCheck['resolved_ips'][0] ?? null,
                'error'       => $err ?: null,
            ];

            if ($statusCode >= 300 && $statusCode < 400 && !empty($headers['location'])) {
                $nextUrl = $this->resolveRelativeUrl($currentUrl, $headers['location']);
                if ($nextUrl === '') {
                    break;
                }
                $currentUrl = $nextUrl;
                continue;
            }
            break;
        }

        return [
            'checked'      => true,
            'blocked_ssrf' => false,
            'chain'        => $chain,
            'final_url'    => $currentUrl,
            'hops'         => max(0, count($chain) - 1),
            'error'        => null,
        ];
    }

    private function resolveRelativeUrl(string $baseUrl, string $location): string
    {
        $location = trim($location);
        if (preg_match('/^https?:\/\//i', $location)) {
            return $location;
        }
        $base = @parse_url($baseUrl);
        if (!is_array($base) || empty($base['scheme']) || empty($base['host'])) {
            return '';
        }
        $prefix = $base['scheme'] . '://' . $base['host'] . (!empty($base['port']) ? ':' . $base['port'] : '');
        if (str_starts_with($location, '//')) {
            return $base['scheme'] . ':' . $location;
        }
        if (str_starts_with($location, '/')) {
            return $prefix . $location;
        }
        $dir = rtrim(dirname($base['path'] ?? '/'), '/');
        return $prefix . $dir . '/' . $location;
    }

    private function matchesAnyDomain(string $host, array $officialDomains): bool
    {
        $host = strtolower($host);
        foreach ($officialDomains as $dom) {
            if ($host === $dom || str_ends_with($host, '.' . $dom)) {
                return true;
            }
        }
        return false;
    }

    private function buildSummaryText(string $domain, string $riskLevel, int $score, string $extSummary): string
    {
        $extNote = match ($extSummary) {
            'malicious_flagged'   => 'External threat intelligence flagged this URL as malicious.',
            'not_configured'      => 'External reputation APIs not configured; assessment based on local analysis and FraudGuard database.',
            'service_unavailable' => 'External reputation APIs were unavailable; assessment based on local analysis and FraudGuard database.',
            default               => 'Local structural analysis and external reputation checks completed.',
        };
        return "URL domain '{$domain}' classified as {$riskLevel} Risk ({$score}/100). {$extNote}";
    }

    private function invalidResult(string $submittedUrl, string $message): array
    {
        return [
            'detection_type'             => 'url',
            'input_reference'            => $submittedUrl,
            'normalized_url'             => '',
            'normalized_domain'          => '',
            'is_https'                   => false,
            'risk_score'                 => 0,
            'risk_level'                 => 'Inconclusive',
            'classification'             => 'invalid_input',
            'findings'                   => [$message],
            'evidence'                   => [
                RiskScoringService::evidence('url_invalid', 'validation', 'Info', 'Invalid URL', $message, 0, 'local_engine', $submittedUrl)
            ],
            'external_reputation_status' => ['summary' => 'skipped', 'providers' => []],
            'recommended_action'         => 'Verify that you entered a complete web URL (e.g. https://example.com).',
            'summary'                    => $message,
            'analyzed_at'                => date('Y-m-d H:i:s'),
        ];
    }
}
