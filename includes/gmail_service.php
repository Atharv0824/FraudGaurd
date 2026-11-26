<?php
/**
 * FraudGuard - Shared Gmail API v1 Service
 * Handles encrypted OAuth token refresh, query filtering, pagination,
 * safe attachment metadata inspection, and unified EmailAnalyzer execution.
 */

require_once __DIR__ . '/email_analyzer.php';

function gmailBase64UrlDecode(string $data): string {
    $rem = strlen($data) % 4;
    if ($rem) {
        $data .= str_repeat('=', 4 - $rem);
    }
    return base64_decode(strtr($data, '-_', '+/')) ?: '';
}

function gmailExtractBodyAndAttachments(array $payload): array {
    $plain = '';
    $html  = '';
    $attachments = [];

    $walk = function ($part) use (&$walk, &$plain, &$html, &$attachments) {
        $mime = strtolower((string)($part['mimeType'] ?? ''));
        $filename = trim((string)($part['filename'] ?? ''));

        if ($filename !== '') {
            $attachments[] = [
                'filename' => $filename,
                'mime'     => $mime,
                'size'     => (int)($part['body']['size'] ?? 0),
            ];
            return; // Never download or execute attachment bytes
        }

        $data = $part['body']['data'] ?? '';
        if ($data !== '') {
            $decoded = gmailBase64UrlDecode($data);
            if ($mime === 'text/plain' && $plain === '') {
                $plain = $decoded;
            } elseif ($mime === 'text/html' && $html === '') {
                $withLinks = preg_replace('/<a[^>]+href=["\'](https?:\/\/[^"\']+)["\'][^>]*>(.*?)<\/a>/is', '$2 ($1)', $decoded);
                $html = trim(html_entity_decode(strip_tags((string)$withLinks), ENT_QUOTES | ENT_HTML5, 'UTF-8'));
            } elseif ($plain === '' && $html === '') {
                $plain = strip_tags($decoded);
            }
        }
        if (!empty($part['parts']) && is_array($part['parts'])) {
            foreach ($part['parts'] as $sub) {
                $walk($sub);
            }
        }
    };

    $walk($payload);
    return [
        'body'        => trim($plain !== '' ? $plain : $html),
        'attachments' => $attachments,
    ];
}

function gmailGetValidTokenForConnection(PDO $pdo, array $conn): array {
    $accessToken = fg_decrypt($conn['encrypted_access_token'] ?? '');
    $refreshToken = fg_decrypt($conn['encrypted_refresh_token'] ?? '');
    $expiresAt = (int)($conn['token_expires_at'] ?? 0);

    if ($accessToken !== '' && time() < ($expiresAt - 60)) {
        return ['token' => $accessToken, 'connection' => $conn];
    }

    if ($refreshToken === '') {
        $pdo->prepare("UPDATE email_connections SET status = 'expired', updated_at = CURRENT_TIMESTAMP WHERE id = ?")
            ->execute([$conn['id']]);
        return ['error' => 'Gmail OAuth session expired and no refresh token is available. Please reconnect Gmail.'];
    }

    $clientId     = getAppSetting($pdo, 'google_client_id', 'GOOGLE_CLIENT_ID');
    $clientSecret = getAppSetting($pdo, 'google_client_secret', 'GOOGLE_CLIENT_SECRET');

    $resp = httpRequest(
        'https://oauth2.googleapis.com/token',
        'POST',
        ['Content-Type: application/x-www-form-urlencoded'],
        http_build_query([
            'client_id'     => $clientId,
            'client_secret' => $clientSecret,
            'refresh_token' => $refreshToken,
            'grant_type'    => 'refresh_token',
        ])
    );

    $data = json_decode($resp['body'], true);
    if ($resp['status'] !== 200 || empty($data['access_token'])) {
        $errCode = $data['error'] ?? '';
        $newStatus = ($errCode === 'invalid_grant') ? 'revoked' : 'expired';
        $pdo->prepare("UPDATE email_connections SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?")
            ->execute([$newStatus, $conn['id']]);
        return ['error' => 'Could not refresh Gmail token (' . ($data['error_description'] ?? $errCode ?: 'HTTP ' . $resp['status']) . '). Please reconnect Gmail.'];
    }

    $newToken = $data['access_token'];
    $newExp   = time() + (int)($data['expires_in'] ?? 3500);
    $pdo->prepare("UPDATE email_connections SET encrypted_access_token = ?, token_expires_at = ?, status = 'connected', updated_at = CURRENT_TIMESTAMP WHERE id = ?")
        ->execute([fg_encrypt($newToken), $newExp, $conn['id']]);

    $conn['token_expires_at'] = $newExp;
    return ['token' => $newToken, 'connection' => $conn];
}

function gmailGetActiveConnectionAndToken(PDO $pdo, ?int $userId = null): array {
    $row = null;
    if ($userId !== null) {
        $stmt = $pdo->prepare("SELECT * FROM email_connections WHERE provider = 'gmail' AND status IN ('connected', 'expired') AND (user_id = ? OR user_id IS NULL) ORDER BY updated_at DESC, id DESC LIMIT 1");
        $stmt->execute([$userId]);
        $row = $stmt->fetch();
    }
    if (!$row) {
        $row = $pdo->query("SELECT * FROM email_connections WHERE provider = 'gmail' AND status IN ('connected', 'expired') ORDER BY updated_at DESC, id DESC LIMIT 1")->fetch();
    }
    if (!$row) {
        return ['error' => 'No Gmail account connected yet. Click "Connect Gmail with Google" first.'];
    }
    return gmailGetValidTokenForConnection($pdo, $row);
}

/**
 * Build Gmail API search query string from structured filters
 */
function gmailBuildSearchQuery(array $filters): string {
    $qParts = ['in:inbox'];
    if (!empty($filters['unread'])) {
        $qParts[] = 'is:unread';
    }
    if (!empty($filters['sender'])) {
        $sender = preg_replace('/[^\w@.\-+]/', '', (string)$filters['sender']);
        if ($sender !== '') {
            $qParts[] = 'from:' . $sender;
        }
    }
    if (!empty($filters['date_from']) && preg_match('/^\d{4}-\d{2}-\d{2}$/', $filters['date_from'])) {
        $qParts[] = 'after:' . str_replace('-', '/', $filters['date_from']);
    }
    if (!empty($filters['date_to']) && preg_match('/^\d{4}-\d{2}-\d{2}$/', $filters['date_to'])) {
        // Gmail before: is exclusive, add 1 day
        $nextDay = date('Y/m/d', strtotime($filters['date_to'] . ' +1 day'));
        $qParts[] = 'before:' . $nextDay;
    }
    return implode(' ', $qParts);
}

/**
 * Fetch and analyze a single Gmail message ID, persist into email_scan_history + detection_history
 */
function gmailFetchAndScanMessage(
    PDO $pdo,
    string $accessToken,
    array $connection,
    string $msgId,
    bool $autoReport = false,
    string $sourceLabel = 'Gmail Guard'
): ?array {
    $msgResp = httpRequest(
        'https://gmail.googleapis.com/gmail/v1/users/me/messages/' . urlencode($msgId) . '?format=full',
        'GET',
        ['Authorization: Bearer ' . $accessToken]
    );
    if ($msgResp['status'] !== 200) {
        return null;
    }
    $msgData = json_decode($msgResp['body'], true);
    $payload = $msgData['payload'] ?? [];

    $hdrMap = [];
    foreach (($payload['headers'] ?? []) as $h) {
        $k = strtolower((string)$h['name']);
        $hdrMap[$k] = isset($hdrMap[$k]) ? ($hdrMap[$k] . ' ; ' . $h['value']) : $h['value'];
    }

    $fromRaw = $hdrMap['from'] ?? '';
    $senderName = '';
    $senderEmail = '';
    if (preg_match('/^(.*?)\s*<([^>]+@[^>]+)>/', $fromRaw, $fm)) {
        $senderName = trim($fm[1], " \"'");
        $senderEmail = strtolower(trim($fm[2]));
    } elseif (preg_match('/([a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,})/i', $fromRaw, $fm)) {
        $senderEmail = strtolower(trim($fm[1]));
    }

    $replyTo = '';
    if (!empty($hdrMap['reply-to']) && preg_match('/([a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,})/i', $hdrMap['reply-to'], $rm)) {
        $replyTo = strtolower(trim($rm[1]));
    }

    $extracted = gmailExtractBodyAndAttachments($payload);
    $bodyText  = $extracted['body'] !== '' ? $extracted['body'] : (string)($msgData['snippet'] ?? '');
    $receivedAt = !empty($msgData['internalDate'])
        ? date('Y-m-d H:i:s', (int)((int)$msgData['internalDate'] / 1000))
        : date('Y-m-d H:i:s');

    $emailInput = [
        'sender_name'  => $senderName,
        'sender_email' => $senderEmail,
        'reply_to'     => $replyTo,
        'subject'      => $hdrMap['subject'] ?? '(No Subject)',
        'received_at'  => $receivedAt,
        'auth_results' => ($hdrMap['authentication-results'] ?? '') . ' ' . ($hdrMap['received-spf'] ?? ''),
        'attachments'  => $extracted['attachments'],
        'body'         => $bodyText,
    ];

    $engine = getDetectionEngine($pdo);
    $userId = $connection['user_id'] ? (int)$connection['user_id'] : null;

    // Check deduplication by gmail_msg_id
    $prevStmt = $pdo->prepare("SELECT id, detection_id, incident_ref FROM email_scan_history WHERE gmail_msg_id = ? LIMIT 1");
    $prevStmt->execute([$msgId]);
    $prev = $prevStmt->fetch();

    $analysis = $engine->analyzeEmail($emailInput, 'email_auto', $userId, !$prev);

    $ingested = null;
    if ($prev) {
        if (!empty($prev['incident_ref'])) {
            $ingested = ['reference_id' => $prev['incident_ref'], 'already_logged' => true];
        }
    } else {
        if ($analysis['is_fraud'] && $autoReport) {
            $ingested = autoIngestFraudEmail($pdo, $analysis, $bodyText, 0.0, "{$sourceLabel} ({$connection['email_address']})");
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
            $msgId,
            mb_substr($senderName, 0, 155),
            mb_substr($senderEmail ?: $fromRaw, 0, 185),
            mb_substr((string)($analysis['sender_domain'] ?? ''), 0, 155),
            mb_substr($replyTo, 0, 185),
            mb_substr((string)$emailInput['subject'], 0, 500),
            $receivedAt,
            $analysis['auth']['spf'] ?? 'not_present',
            $analysis['auth']['dkim'] ?? 'not_present',
            $analysis['auth']['dmarc'] ?? 'not_present',
            !empty($analysis['has_suspicious_attachments']) ? 1 : 0,
            implode(', ', $analysis['attachment_names'] ?? []),
            (int)$analysis['risk_score'],
            $analysis['risk_level'],
            $analysis['verdict'],
            json_encode($analysis['extracted_urls'] ?? []),
            json_encode($analysis['findings'] ?? []),
            $ingested['reference_id'] ?? null,
        ]);

        // Legacy table sync
        $pdo->prepare("INSERT OR IGNORE INTO gmail_scanned_messages (gmail_msg_id, incident_ref, verdict) VALUES (?, ?, ?)")
            ->execute([$msgId, $ingested['reference_id'] ?? null, $analysis['verdict']]);
    }

    return [
        'gmail_msg_id'  => $msgId,
        'email'         => [
            'sender_name'  => $senderName,
            'sender_email' => $senderEmail ?: $fromRaw,
            'subject'      => $emailInput['subject'],
            'received_at'  => $receivedAt,
            'body'         => mb_substr($bodyText, 0, 450) . (mb_strlen($bodyText) > 450 ? '...' : ''),
        ],
        'analysis'      => $analysis,
        'auto_incident' => $ingested,
    ];
}
