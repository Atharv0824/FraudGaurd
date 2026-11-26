<?php
/**
 * API: Gmail Inbox Listing & Selective / Filtered Scanning Endpoint
 *
 * Actions:
 *   GET/POST ?action=list    -> Lists inbox message metadata (with unread, sender, date_from, date_to, page_token, limit)
 *   GET/POST ?action=scan    -> Scans selected message_ids[] OR filtered query batch (capped at 15 per request)
 *   GET      ?action=history -> Returns persisted email_scan_history filtered by risk level
 */
header('Content-Type: application/json; charset=utf-8');

require_once __DIR__ . '/../includes/gmail_service.php';
require_once __DIR__ . '/../includes/imap_service.php';
require_once __DIR__ . '/../auth/auth.php';

$pdo = getDB();
initEmailGuardTables($pdo);

$user = currentUser();
$userId = $user ? (int)$user['id'] : null;

$raw = file_get_contents('php://input');
$jsonInput = json_decode($raw, true) ?? [];
$action = trim((string)($_GET['action'] ?? $jsonInput['action'] ?? $_POST['action'] ?? 'scan'));

try {
    if ($action === 'history') {
        $riskFilter = trim((string)($_GET['risk_level'] ?? 'all'));
        $limit = max(1, min(100, (int)($_GET['limit'] ?? 30)));
        $where = [];
        $params = [];
        if ($userId !== null && ($user['role'] ?? '') !== 'admin') {
            $where[] = '(user_id = :uid OR user_id IS NULL)';
            $params['uid'] = $userId;
        }
        if ($riskFilter === 'suspicious') {
            $where[] = "risk_level = 'Medium'";
        } elseif ($riskFilter === 'high') {
            $where[] = "risk_level = 'High'";
        } elseif ($riskFilter === 'critical') {
            $where[] = "risk_level = 'Critical'";
        } elseif ($riskFilter === 'safe') {
            $where[] = "risk_level = 'Low'";
        }
        $wc = count($where) ? 'WHERE ' . implode(' AND ', $where) : '';
        $stmt = $pdo->prepare("SELECT * FROM email_scan_history {$wc} ORDER BY scanned_at DESC, id DESC LIMIT {$limit}");
        $stmt->execute($params);
        echo json_encode(['success' => true, 'data' => $stmt->fetchAll()]);
        exit;
    }

    // Check if active connection is IMAP (Email + App Password) vs Google OAuth
    $connStmt = $pdo->prepare("SELECT * FROM email_connections WHERE provider IN ('gmail', 'imap') AND status = 'connected' " . ($userId !== null ? "AND (user_id = ? OR user_id IS NULL) " : "") . "ORDER BY updated_at DESC, id DESC LIMIT 1");
    $connStmt->execute($userId !== null ? [$userId] : []);
    $directConn = $connStmt->fetch();

    $limit     = max(1, min(15, (int)($_GET['limit'] ?? $jsonInput['limit'] ?? 8)));
    $pageToken = trim((string)($_GET['page_token'] ?? $jsonInput['page_token'] ?? ''));
    $filters   = [
        'unread'    => !empty($_GET['unread'] ?? $jsonInput['unread'] ?? false),
        'sender'    => trim((string)($_GET['sender'] ?? $jsonInput['sender'] ?? '')),
        'date_from' => trim((string)($_GET['date_from'] ?? $jsonInput['date_from'] ?? '')),
        'date_to'   => trim((string)($_GET['date_to'] ?? $jsonInput['date_to'] ?? '')),
    ];

    if ($directConn && ($directConn['provider'] ?? '') === 'imap') {
        $appPass = fg_decrypt($directConn['encrypted_access_token'] ?? '');
        $host = fg_decrypt($directConn['encrypted_refresh_token'] ?? '') ?: imapGuessHostFromEmail($directConn['email_address']);
        $imap = new SimpleImapClient();
        $connRes = $imap->connect($host, 993, $directConn['email_address'], $appPass);
        if (!$connRes['success']) {
            http_response_code(502);
            echo json_encode(['success' => false, 'error' => $connRes['error']]);
            exit;
        }
        try {
            if ($action === 'list') {
                $uids = $imap->listRecentIds($limit, $filters);
                $items = [];
                foreach ($uids as $uid) {
                    $meta = $imap->fetchHeaderMeta($uid);
                    if ($meta) {
                        $items[] = $meta;
                    }
                }
                echo json_encode([
                    'success'         => true,
                    'gmail_address'   => $directConn['email_address'],
                    'query'           => 'IMAP INBOX (' . $host . ')',
                    'next_page_token' => null,
                    'messages'        => $items,
                ]);
                exit;
            }

            $autoReport = ($_GET['auto_report'] ?? $jsonInput['auto_report'] ?? '0') === '1';
            $selectedIds = $jsonInput['message_ids'] ?? [];
            $targetUids = (is_array($selectedIds) && count($selectedIds) > 0)
                ? array_slice(array_values(array_filter(array_map('strval', $selectedIds))), 0, 15)
                : $imap->listRecentIds($limit, $filters);

            $results = [];
            foreach ($targetUids as $uid) {
                $scannedItem = imapFetchAndScanMessage($pdo, $imap, $directConn, $uid, $autoReport);
                if ($scannedItem !== null) {
                    $results[] = $scannedItem;
                }
            }
            $pdo->prepare("UPDATE email_connections SET last_sync_at = CURRENT_TIMESTAMP WHERE id = ?")->execute([$directConn['id']]);
            echo json_encode([
                'success'         => true,
                'mode'            => 'imap_live',
                'gmail_address'   => $directConn['email_address'],
                'scanned'         => count($results),
                'next_page_token' => null,
                'results'         => $results,
            ]);
            exit;
        } finally {
            $imap->close();
        }
    }

    $auth = gmailGetActiveConnectionAndToken($pdo, $userId);
    if (!empty($auth['error'])) {
        http_response_code(400);
        echo json_encode(['success' => false, 'error' => $auth['error']]);
        exit;
    }

    $token = $auth['token'];
    $conn  = $auth['connection'];

    // Mode A: List message headers for selective scanning
    if ($action === 'list') {
        $q = gmailBuildSearchQuery($filters);
        $url = 'https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults=' . $limit . '&q=' . urlencode($q);
        if ($pageToken !== '') {
            $url .= '&pageToken=' . urlencode($pageToken);
        }
        $listResp = httpRequest($url, 'GET', ['Authorization: Bearer ' . $token]);
        if ($listResp['status'] !== 200) {
            $errJson = json_decode($listResp['body'], true);
            http_response_code(502);
            echo json_encode(['success' => false, 'error' => 'Gmail API error: ' . ($errJson['error']['message'] ?? $listResp['error'] ?: 'HTTP ' . $listResp['status'])]);
            exit;
        }
        $listData = json_decode($listResp['body'], true);
        $items = [];
        foreach (($listData['messages'] ?? []) as $m) {
            $metaResp = httpRequest(
                'https://gmail.googleapis.com/gmail/v1/users/me/messages/' . urlencode($m['id']) . '?format=metadata&metadataHeaders=From&metadataHeaders=Subject&metadataHeaders=Date',
                'GET',
                ['Authorization: Bearer ' . $token]
            );
            if ($metaResp['status'] !== 200) {
                continue;
            }
            $md = json_decode($metaResp['body'], true);
            $hdr = [];
            foreach (($md['payload']['headers'] ?? []) as $h) {
                $hdr[strtolower($h['name'])] = $h['value'];
            }
            $items[] = [
                'gmail_msg_id' => $m['id'],
                'from'         => $hdr['from'] ?? 'Unknown',
                'subject'      => $hdr['subject'] ?? '(No Subject)',
                'date'         => $hdr['date'] ?? '',
                'snippet'      => $md['snippet'] ?? '',
            ];
        }

        echo json_encode([
            'success'         => true,
            'gmail_address'   => $conn['email_address'],
            'query'           => $q,
            'next_page_token' => $listData['nextPageToken'] ?? null,
            'messages'        => $items,
        ]);
        exit;
    }

    // Mode B: Scan selected IDs or filtered batch
    $autoReport = ($_GET['auto_report'] ?? $jsonInput['auto_report'] ?? '0') === '1';
    $selectedIds = $jsonInput['message_ids'] ?? [];
    $targetIds = [];
    $nextPageToken = null;

    if (is_array($selectedIds) && count($selectedIds) > 0) {
        $targetIds = array_slice(array_values(array_filter(array_map('strval', $selectedIds))), 0, 15);
    } else {
        $q = gmailBuildSearchQuery($filters);
        $url = 'https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults=' . $limit . '&q=' . urlencode($q);
        if ($pageToken !== '') {
            $url .= '&pageToken=' . urlencode($pageToken);
        }
        $listResp = httpRequest($url, 'GET', ['Authorization: Bearer ' . $token]);
        if ($listResp['status'] !== 200) {
            $errJson = json_decode($listResp['body'], true);
            http_response_code(502);
            echo json_encode([
                'success' => false,
                'error'   => 'Gmail API error: ' . ($errJson['error']['message'] ?? $listResp['error'] ?: 'HTTP ' . $listResp['status'])
            ]);
            exit;
        }
        $listData = json_decode($listResp['body'], true);
        $nextPageToken = $listData['nextPageToken'] ?? null;
        foreach (($listData['messages'] ?? []) as $m) {
            $targetIds[] = $m['id'];
        }
    }

    $results = [];
    foreach ($targetIds as $msgId) {
        $scannedItem = gmailFetchAndScanMessage($pdo, $token, $conn, $msgId, $autoReport, 'Gmail Guard');
        if ($scannedItem !== null) {
            $results[] = $scannedItem;
        }
    }

    $pdo->prepare("UPDATE email_connections SET last_sync_at = CURRENT_TIMESTAMP WHERE id = ?")->execute([$conn['id']]);

    echo json_encode([
        'success'         => true,
        'mode'            => 'gmail_live',
        'gmail_address'   => $conn['email_address'],
        'scanned'         => count($results),
        'next_page_token' => $nextPageToken,
        'results'         => $results,
    ]);
} catch (\Throwable $e) {
    error_log('gmail_scan error: ' . $e->getMessage());
    http_response_code(500);
    echo json_encode(['success' => false, 'error' => 'Gmail scan failed: ' . $e->getMessage()]);
}
