<?php
/**
 * FraudGuard - Lightweight Pure-PHP IMAP over TLS Client (Read-Only)
 * Works out-of-the-box with built-in OpenSSL (no php-imap extension or API keys needed).
 * Connects to Gmail, Outlook, Yahoo, or custom IMAP servers using Email + App Password.
 */

require_once __DIR__ . '/email_analyzer.php';

function imapGuessHostFromEmail(string $email): string {
    $domain = strtolower(substr(strrchr($email, '@') ?: '', 1));
    return match ($domain) {
        'gmail.com', 'googlemail.com' => 'imap.gmail.com',
        'outlook.com', 'hotmail.com', 'live.com', 'msn.com' => 'outlook.office365.com',
        'yahoo.com', 'yahoo.co.in', 'yahoo.in' => 'imap.mail.yahoo.com',
        'icloud.com', 'me.com' => 'imap.mail.me.com',
        'zoho.com', 'zoho.in' => 'imap.zoho.com',
        default => $domain !== '' ? ('imap.' . $domain) : 'imap.gmail.com',
    };
}

class SimpleImapClient {
    /** @var resource|null */
    private $sock = null;
    private int $tagNum = 0;
    private int $existsCount = 0;

    public function connect(string $host, int $port, string $email, string $password): array {
        $ctx = stream_context_create([
            'ssl' => [
                'verify_peer'      => true,
                'verify_peer_name' => true,
            ]
        ]);
        $sock = @stream_socket_client("ssl://{$host}:{$port}", $errno, $errstr, 12, STREAM_CLIENT_CONNECT, $ctx);
        if (!$sock) {
            return ['success' => false, 'error' => "Could not connect to mail server {$host}:{$port} ({$errstr})."];
        }
        stream_set_timeout($sock, 15);
        $this->sock = $sock;

        $greeting = $this->readLine();
        if (!str_starts_with($greeting, '* OK')) {
            $this->close();
            return ['success' => false, 'error' => 'Mail server rejected IMAP greeting.'];
        }

        $safeUser = $this->quote($email);
        $safePass = $this->quote($password);
        $loginRes = $this->command("LOGIN {$safeUser} {$safePass}");
        if (!$loginRes['ok']) {
            // Try RFC 4616 SASL AUTHENTICATE PLAIN with Initial Response (supported by Gmail / Exchange / Dovecot)
            $sasl = base64_encode("\0" . $email . "\0" . $password);
            $plainRes = $this->command("AUTHENTICATE PLAIN {$sasl}");
            if ($plainRes['ok']) {
                $loginRes = $plainRes;
            }
        }
        if (!$loginRes['ok']) {
            $this->close();
            $isGmail = str_contains(strtolower($host), 'gmail');
            $cleanLetters = preg_replace('/[\s\-\x{00A0}]+/u', '', $password);
            $isLettersOnly = (bool)preg_match('/^[a-z]+$/i', (string)$cleanLetters);
            $letterLen = strlen((string)$cleanLetters);
            if ($isGmail && $isLettersOnly && $letterLen !== 16 && $letterLen >= 12 && $letterLen <= 20) {
                $hint = " Your App Password has {$letterLen} letters, but Google App Passwords are ALWAYS 16 letters (4 groups of 4 like xxxx xxxx xxxx xxxx). Check if 1 letter was missed when copying or typing (for example at the end).";
            } elseif ($isGmail && !($isLettersOnly && $letterLen === 16)) {
                $hint = ' You appear to have entered a regular password — Google blocks regular Gmail passwords for inbox access. Open myaccount.google.com/apppasswords (enable 2-Step Verification first), create an App Password named "FraudGuard", and paste all 16 letters here.';
            } elseif ($isGmail) {
                $hint = ' Gmail rejected this 16-letter App Password. Check: (1) On myaccount.google.com/apppasswords, click your profile photo at top-right to confirm it is for ' . $email . ' (not another Google account); (2) In Gmail (mail.google.com -> Settings -> Forwarding and POP/IMAP), select "Enable IMAP" and click Save Changes; (3) Delete and create a fresh App Password.';
            } else {
                $hint = ' Please check your email address, App Password, and whether IMAP access is enabled in your provider settings.';
            }
            return [
                'success' => false,
                'error'   => 'Mailbox sign-in failed (' . ($loginRes['status_text'] ?: 'Invalid credentials') . ').' . $hint,
                'needs_app_password' => $isGmail,
            ];
        }

        $examRes = $this->command('EXAMINE INBOX');
        if (!$examRes['ok']) {
            $this->close();
            return ['success' => false, 'error' => 'Connected, but could not open INBOX read-only.'];
        }
        foreach ($examRes['lines'] as $exLine) {
            if (preg_match('/^\*\s+(\d+)\s+EXISTS/i', $exLine, $em)) {
                $this->existsCount = (int)$em[1];
            }
        }

        return ['success' => true];
    }

    public function listRecentIds(int $limit = 8, array $filters = []): array {
        $limit = max(1, min(15, $limit));
        $hasFilters = !empty($filters['unread'])
            || !empty($filters['sender'])
            || !empty($filters['date_from'])
            || !empty($filters['date_to']);

        // Fast path for unfiltered Gmail / large inboxes: fetch UIDs for only the latest N messages
        if (!$hasFilters && $this->existsCount > 0) {
            $startSeq = max(1, $this->existsCount - $limit + 1);
            $seqRes = $this->command("FETCH {$startSeq}:{$this->existsCount} (UID)");
            if ($seqRes['ok']) {
                $uids = [];
                foreach ($seqRes['lines'] as $line) {
                    if (preg_match('/UID\s+(\d+)/i', $line, $um)) {
                        $uids[] = $um[1];
                    }
                }
                if (!empty($uids)) {
                    return array_slice(array_reverse($uids), 0, $limit);
                }
            }
        }

        $criteria = ['ALL'];
        if (!empty($filters['unread'])) {
            $criteria = ['UNSEEN'];
        }
        if (!empty($filters['sender'])) {
            $sender = preg_replace('/[^\w@.\-+]/', '', (string)$filters['sender']);
            if ($sender !== '') {
                $criteria[] = 'FROM ' . $this->quote($sender);
            }
        }
        if (!empty($filters['date_from']) && preg_match('/^\d{4}-\d{2}-\d{2}$/', $filters['date_from'])) {
            $criteria[] = 'SINCE ' . date('d-M-Y', strtotime($filters['date_from']));
        }
        if (!empty($filters['date_to']) && preg_match('/^\d{4}-\d{2}-\d{2}$/', $filters['date_to'])) {
            $criteria[] = 'BEFORE ' . date('d-M-Y', strtotime($filters['date_to'] . ' +1 day'));
        }

        $res = $this->command('UID SEARCH ' . implode(' ', $criteria));
        if (!$res['ok']) {
            return [];
        }
        $uids = [];
        foreach ($res['lines'] as $line) {
            if (preg_match('/^\*\s+SEARCH\s*(.*)$/i', $line, $m)) {
                $parts = preg_split('/\s+/', trim($m[1]));
                foreach ($parts as $p) {
                    if (ctype_digit($p)) {
                        $uids[] = $p;
                    }
                }
            }
        }
        $uids = array_reverse($uids);
        return array_slice($uids, 0, max(1, min(15, $limit)));
    }

    public function fetchHeaderMeta(string $uid): ?array {
        $raw = $this->fetchRawSection($uid, 'BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)]');
        if ($raw === '') {
            return null;
        }
        $unfolded = preg_replace('/\r?\n[ \t]+/', ' ', $raw);
        $hdr = [];
        foreach (preg_split('/\r?\n/', (string)$unfolded) as $line) {
            if (str_contains($line, ':')) {
                [$k, $v] = explode(':', $line, 2);
                $hdr[strtolower(trim($k))] = trim($v);
            }
        }
        return [
            'gmail_msg_id' => 'imap_' . $uid,
            'from'         => $hdr['from'] ?? 'Unknown',
            'subject'      => $hdr['subject'] ?? '(No Subject)',
            'date'         => $hdr['date'] ?? '',
            'snippet'      => '',
        ];
    }

    public function fetchFullRfc822(string $uid): string {
        return $this->fetchRawSection($uid, 'BODY.PEEK[]');
    }

    public function close(): void {
        if ($this->sock) {
            @fwrite($this->sock, "ZZ LOGOUT\r\n");
            @fclose($this->sock);
            $this->sock = null;
        }
    }

    private function fetchRawSection(string $uid, string $section): string {
        if (!$this->sock || !ctype_digit($uid)) {
            return '';
        }
        $tag = 'A' . (++$this->tagNum);
        fwrite($this->sock, "{$tag} UID FETCH {$uid} ({$section})\r\n");
        $collected = '';
        while (!feof($this->sock)) {
            $line = $this->readLine();
            if ($line === '') {
                break;
            }
            if (str_starts_with($line, $tag . ' ')) {
                break;
            }
            if (preg_match('/\{(\d+)\}\r?\n?$/', $line, $lm)) {
                $bytesLeft = (int)$lm[1];
                $buf = '';
                while ($bytesLeft > 0 && !feof($this->sock)) {
                    $chunk = fread($this->sock, min(8192, $bytesLeft));
                    if ($chunk === false || $chunk === '') {
                        break;
                    }
                    $buf .= $chunk;
                    $bytesLeft -= strlen($chunk);
                }
                if ($buf !== '') {
                    $collected = $buf;
                }
            }
        }
        return $collected;
    }

    private function command(string $cmd): array {
        if (!$this->sock) {
            return ['ok' => false, 'lines' => [], 'status_text' => 'Not connected'];
        }
        $tag = 'A' . (++$this->tagNum);
        fwrite($this->sock, "{$tag} {$cmd}\r\n");
        $lines = [];
        $ok = false;
        $statusText = '';
        while (!feof($this->sock)) {
            $rawLine = @fgets($this->sock, 65536);
            if ($rawLine === false) {
                break;
            }
            $line = rtrim($rawLine, "\r\n");
            if ($line === '') {
                continue;
            }
            if (str_starts_with($line, $tag . ' ')) {
                $rest = substr($line, strlen($tag) + 1);
                $ok = str_starts_with(strtoupper($rest), 'OK');
                $statusText = $rest;
                break;
            }
            $lines[] = $line;
        }
        return ['ok' => $ok, 'lines' => $lines, 'status_text' => $statusText];
    }

    private function readLine(): string {
        if (!$this->sock) {
            return '';
        }
        $line = @fgets($this->sock, 65536);
        return $line === false ? '' : $line;
    }

    private function quote(string $val): string {
        return '"' . str_replace(['\\', '"'], ['\\\\', '\\"'], $val) . '"';
    }
}

function imapFetchAndScanMessage(
    PDO $pdo,
    SimpleImapClient $imap,
    array $connection,
    string $uid,
    bool $autoReport = false
): ?array {
    $cleanUid = str_replace('imap_', '', $uid);
    $rawMime = $imap->fetchFullRfc822($cleanUid);
    if ($rawMime === '') {
        return null;
    }

    $engine = getDetectionEngine($pdo);
    $userId = $connection['user_id'] ? (int)$connection['user_id'] : null;
    $msgKey = 'imap_' . $connection['id'] . '_' . $cleanUid;

    $prevStmt = $pdo->prepare("SELECT id, detection_id, incident_ref FROM email_scan_history WHERE gmail_msg_id = ? LIMIT 1");
    $prevStmt->execute([$msgKey]);
    $prev = $prevStmt->fetch();

    $analysis = $engine->analyzeEmail(['raw_eml' => $rawMime], 'email_auto', $userId, !$prev);

    $ingested = null;
    if ($prev) {
        if (!empty($prev['incident_ref'])) {
            $ingested = ['reference_id' => $prev['incident_ref'], 'already_logged' => true];
        }
    } else {
        if ($analysis['is_fraud'] && $autoReport) {
            $ingested = autoIngestFraudEmail($pdo, $analysis, $rawMime, 0.0, "Mailbox Guard ({$connection['email_address']})");
            if (!empty($analysis['scan_ref'])) {
                $engine->results->linkIncident($analysis['scan_ref'], $ingested['reference_id']);
            }
        }

        $pdo->prepare("
            INSERT INTO email_scan_history (
                user_id, connection_id, detection_id, gmail_msg_id, sender_name, sender_email,
                sender_domain, reply_to, subject, received_at, auth_spf, auth_dkim, auth_dmarc,
                has_suspicious_attachments, attachment_names, risk_score, risk_level, verdict,
                extracted_urls_json, findings_json, incident_ref, scanned_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
        ")->execute([
            $userId,
            $connection['id'],
            $analysis['detection_id'] ?? null,
            $msgKey,
            mb_substr((string)$analysis['sender_name'], 0, 155),
            mb_substr((string)$analysis['sender_email'], 0, 185),
            mb_substr((string)$analysis['sender_domain'], 0, 155),
            mb_substr((string)$analysis['reply_to'], 0, 185),
            mb_substr((string)$analysis['subject'], 0, 500),
            $analysis['received_at'],
            $analysis['auth']['spf'],
            $analysis['auth']['dkim'],
            $analysis['auth']['dmarc'],
            $analysis['has_suspicious_attachments'] ? 1 : 0,
            implode(', ', $analysis['attachment_names']),
            (int)$analysis['risk_score'],
            $analysis['risk_level'],
            $analysis['verdict'],
            json_encode($analysis['extracted_urls']),
            json_encode($analysis['red_flags']),
            $ingested['reference_id'] ?? null,
        ]);
    }

    return [
        'gmail_msg_id' => $msgKey,
        'email'        => [
            'sender_name'  => $analysis['sender_name'],
            'sender_email' => $analysis['sender_email'],
            'subject'      => $analysis['subject'],
            'received_at'  => $analysis['received_at'],
            'body'         => '',
        ],
        'analysis'      => $analysis,
        'auto_incident' => $ingested,
    ];
}
