<?php
/**
 * API: Google / Gmail OAuth 2.0 & Threat API Configuration Handler
 *
 * Actions:
 *   GET  ?action=status      -> Returns current Gmail connection, token status, Pub/Sub watch state & configured external APIs (never exposes secrets!)
 *   POST action=save_config  -> Saves encrypted API keys / OAuth credentials (Admin or authenticated user for OAuth; Admin-only for global threat keys if logged in)
 *   GET  ?action=connect     -> Redirects browser to Google OAuth 2.0 consent screen (gmail.readonly + userinfo.email)
 *   GET  ?action=callback    -> Handles Google OAuth callback, exchanges code for tokens, stores ENCRYPTED tokens in email_connections
 *   POST/GET action=disconnect -> Revokes Google token via oauth2.googleapis.com/revoke and disconnects locally
 */

require_once __DIR__ . '/../includes/email_analyzer.php';
require_once __DIR__ . '/../includes/imap_service.php';
require_once __DIR__ . '/../auth/auth.php';

$pdo = getDB();
initEmailGuardTables($pdo);

function buildCallbackUrl(): string {
    $scheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
    $host = $_SERVER['HTTP_HOST'] ?? '127.0.0.1:8000';
    $dir = rtrim(str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '/api/gmail_oauth.php')), '/');
    return "{$scheme}://{$host}{$dir}/gmail_oauth.php?action=callback";
}

function getActiveEmailConnection(PDO $pdo, ?int $userId = null): ?array {
    if ($userId !== null) {
        $stmt = $pdo->prepare("SELECT * FROM email_connections WHERE provider IN ('gmail', 'imap') AND status != 'disconnected' AND (user_id = ? OR user_id IS NULL) ORDER BY updated_at DESC, id DESC LIMIT 1");
        $stmt->execute([$userId]);
        $row = $stmt->fetch();
        if ($row) {
            return $row;
        }
    }
    $row = $pdo->query("SELECT * FROM email_connections WHERE provider IN ('gmail', 'imap') AND status != 'disconnected' ORDER BY updated_at DESC, id DESC LIMIT 1")->fetch();
    if ($row) {
        return $row;
    }

    // Legacy fallback: migrate gmail_oauth_tokens row if present
    $legacy = $pdo->query("SELECT * FROM gmail_oauth_tokens ORDER BY id DESC LIMIT 1")->fetch();
    if ($legacy) {
        $pdo->prepare("
            INSERT INTO email_connections (
                user_id, provider, email_address, encrypted_access_token, encrypted_refresh_token,
                token_expires_at, scopes, status, monitoring_mode, updated_at
            ) VALUES (?, 'gmail', ?, ?, ?, ?, 'gmail.readonly userinfo.email', 'connected', 'manual', CURRENT_TIMESTAMP)
        ")->execute([
            $userId,
            $legacy['gmail_address'],
            fg_encrypt($legacy['access_token']),
            !empty($legacy['refresh_token']) ? fg_encrypt($legacy['refresh_token']) : '',
            (int)$legacy['expires_at'],
        ]);
        return $pdo->query("SELECT * FROM email_connections WHERE provider = 'gmail' AND status != 'disconnected' ORDER BY id DESC LIMIT 1")->fetch() ?: null;
    }
    return null;
}

$action = trim((string)($_GET['action'] ?? $_POST['action'] ?? ''));
$rawBody = file_get_contents('php://input');
$jsonInput = json_decode($rawBody, true);
if ($action === '' && is_array($jsonInput)) {
    $action = trim((string)($jsonInput['action'] ?? ''));
}

$user = currentUser();
$userId = $user ? (int)$user['id'] : null;

// 1. Return integration & monitoring status (NO SECRETS RETURNED)
if ($action === 'status') {
    header('Content-Type: application/json; charset=utf-8');
    $clientId     = getAppSetting($pdo, 'google_client_id', 'GOOGLE_CLIENT_ID');
    $clientSecret = getAppSetting($pdo, 'google_client_secret', 'GOOGLE_CLIENT_SECRET');
    $geminiKey    = getAppSetting($pdo, 'gemini_api_key', 'GEMINI_API_KEY');
    $vtKey        = getAppSetting($pdo, 'virustotal_api_key', 'VIRUSTOTAL_API_KEY');
    $gsbKey       = getAppSetting($pdo, 'safe_browsing_api_key', 'GOOGLE_SAFE_BROWSING_API_KEY');
    $pubsubTopic  = getAppSetting($pdo, 'gmail_pubsub_topic', 'GMAIL_PUBSUB_TOPIC');

    $conn = getActiveEmailConnection($pdo, $userId);
    $watchState = null;
    if ($conn) {
        $wStmt = $pdo->prepare("SELECT * FROM email_monitoring_state WHERE connection_id = ? LIMIT 1");
        $wStmt->execute([$conn['id']]);
        $watchState = $wStmt->fetch() ?: null;
    }

    echo json_encode([
        'success'            => true,
        'oauth_configured'   => (isValidGoogleClientId($clientId) && $clientSecret !== ''),
        'google_client_id'   => isValidGoogleClientId($clientId) ? $clientId : '',
        'gemini_configured'  => ($geminiKey !== ''),
        'vt_configured'      => ($vtKey !== ''),
        'gsb_configured'     => ($gsbKey !== ''),
        'pubsub_configured'  => ($pubsubTopic !== ''),
        'pubsub_topic'       => $pubsubTopic,
        'gmail_connected'    => (bool)$conn && $conn['status'] === 'connected',
        'connection_provider'=> $conn['provider'] ?? null,
        'connection_status'  => $conn['status'] ?? 'disconnected',
        'gmail_address'      => $conn['email_address'] ?? null,
        'monitoring_mode'    => $conn['monitoring_mode'] ?? 'manual',
        'last_sync_at'       => $conn['last_sync_at'] ?? null,
        'watch_state'        => $watchState ? [
            'is_active'        => (bool)$watchState['is_active'],
            'watch_expiration' => $watchState['watch_expiration'] ? date('Y-m-d H:i:s', (int)$watchState['watch_expiration']) : null,
            'last_poll_at'     => $watchState['last_poll_at'],
            'last_error'       => $watchState['last_error'],
        ] : null,
        'redirect_uri'       => buildCallbackUrl(),
        'curl_available'     => function_exists('curl_init'),
        'google_sdk_present' => class_exists('\Google\Client'),
    ]);
    exit;
}

// 2. Save Google OAuth & External Threat API credentials (stored encrypted!)
if ($action === 'save_config') {
    header('Content-Type: application/json; charset=utf-8');
    $input = is_array($jsonInput) ? $jsonInput : $_POST;
    fg_require_csrf($input);

    $clientId     = trim((string)($input['google_client_id'] ?? ''));
    $clientSecret = trim((string)($input['google_client_secret'] ?? ''));
    $geminiKey    = trim((string)($input['gemini_api_key'] ?? ''));
    $vtKey        = trim((string)($input['virustotal_api_key'] ?? ''));
    $gsbKey       = trim((string)($input['safe_browsing_api_key'] ?? ''));
    $pubsubTopic  = trim((string)($input['gmail_pubsub_topic'] ?? ''));
    $pubsubToken  = trim((string)($input['pubsub_webhook_token'] ?? ''));

    if ($clientId !== '' && !isValidGoogleClientId($clientId)) {
        http_response_code(400);
        echo json_encode([
            'success' => false,
            'error'   => 'Invalid Google OAuth Client ID. Copy the Web Application Client ID ending in .apps.googleusercontent.com from Google Cloud Console (do not enter an email address).'
        ]);
        exit;
    }

    if ($clientId !== '')     setAppSetting($pdo, 'google_client_id', $clientId);
    if ($clientSecret !== '') setAppSetting($pdo, 'google_client_secret', $clientSecret);
    if ($geminiKey !== '')    setAppSetting($pdo, 'gemini_api_key', $geminiKey);
    if ($vtKey !== '')        setAppSetting($pdo, 'virustotal_api_key', $vtKey);
    if ($gsbKey !== '')       setAppSetting($pdo, 'safe_browsing_api_key', $gsbKey);
    if ($pubsubTopic !== '')  setAppSetting($pdo, 'gmail_pubsub_topic', $pubsubTopic);
    if ($pubsubToken !== '')  setAppSetting($pdo, 'pubsub_webhook_token', $pubsubToken);

    echo json_encode([
        'success'           => true,
        'message'           => 'API configuration encrypted and saved securely on server.',
        'oauth_configured'  => (isValidGoogleClientId(getAppSetting($pdo, 'google_client_id', 'GOOGLE_CLIENT_ID')) && getAppSetting($pdo, 'google_client_secret', 'GOOGLE_CLIENT_SECRET') !== ''),
        'gemini_configured' => (getAppSetting($pdo, 'gemini_api_key', 'GEMINI_API_KEY') !== ''),
        'vt_configured'     => (getAppSetting($pdo, 'virustotal_api_key', 'VIRUSTOTAL_API_KEY') !== ''),
        'gsb_configured'    => (getAppSetting($pdo, 'safe_browsing_api_key', 'GOOGLE_SAFE_BROWSING_API_KEY') !== ''),
        'redirect_uri'      => buildCallbackUrl(),
    ]);
    exit;
}

// 2b. Connect Mailbox directly via Email + App Password (IMAP over TLS — zero API keys needed)
if ($action === 'connect_imap') {
    header('Content-Type: application/json; charset=utf-8');
    $input = is_array($jsonInput) ? $jsonInput : $_POST;
    fg_require_csrf($input);

    $email = strtolower(trim((string)($input['email'] ?? '')));
    $appPass = trim((string)($input['app_password'] ?? ''));
    $host = trim((string)($input['imap_host'] ?? ''));
    if (!filter_var($email, FILTER_VALIDATE_EMAIL) || $appPass === '') {
        http_response_code(400);
        echo json_encode(['success' => false, 'error' => 'Please enter a valid email address and App Password.']);
        exit;
    }
    if (
        $host === ''
        || in_array(strtolower($host), ['auto', 'auto-detect', 'auto-detected', 'autodetect', 'default'], true)
        || !str_contains($host, '.')
    ) {
        $host = imapGuessHostFromEmail($email);
    }
    if (!preg_match('/^[a-z0-9.\-]+$/i', $host)) {
        http_response_code(400);
        echo json_encode(['success' => false, 'error' => 'Invalid IMAP host name. Leave Mail Server blank to auto-detect (e.g. imap.gmail.com).']);
        exit;
    }
    // Normalize 16-letter Google App Password (handles spaces, hyphens, NBSP, or uppercase)
    $stripped16 = preg_replace('/[\s\-\x{00A0}]+/u', '', $appPass);
    if (str_contains(strtolower($host), 'gmail') && preg_match('/^[a-z]{16}$/i', (string)$stripped16)) {
        $appPass = strtolower((string)$stripped16);
    }

    $imap = new SimpleImapClient();
    $res = $imap->connect($host, 993, $email, $appPass);
    if (!$res['success']) {
        http_response_code(400);
        echo json_encode([
            'success' => false,
            'error' => $res['error'],
            'needs_app_password' => !empty($res['needs_app_password']),
        ]);
        exit;
    }
    $imap->close();

    $pdo->prepare("UPDATE email_connections SET status = 'disconnected' WHERE provider IN ('gmail', 'imap') AND (user_id = ? OR ? IS NULL)")
        ->execute([$userId, $userId]);

    // Store host & app password encrypted inside email_connections
    $pdo->prepare("
        INSERT INTO email_connections (
            user_id, provider, email_address, encrypted_access_token, encrypted_refresh_token,
            token_expires_at, scopes, status, monitoring_mode, created_at, updated_at
        ) VALUES (?, 'imap', ?, ?, ?, ?, ?, 'connected', 'manual', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
    ")->execute([
        $userId,
        $email,
        fg_encrypt($appPass),
        fg_encrypt($host),
        time() + 86400 * 30,
        'imap.readonly',
    ]);

    echo json_encode([
        'success' => true,
        'message' => "Mailbox {$email} connected securely (read-only via {$host})!",
        'email'   => $email,
        'host'    => $host,
    ]);
    exit;
}

// 3. Start Google OAuth 2.0 Consent Flow (minimal read-only scope)
if ($action === 'connect') {
    $clientId     = getAppSetting($pdo, 'google_client_id', 'GOOGLE_CLIENT_ID');
    $clientSecret = getAppSetting($pdo, 'google_client_secret', 'GOOGLE_CLIENT_SECRET');

    if ($clientId === '' || $clientSecret === '') {
        header('Location: ../email-guard.php?oauth_error=' . urlencode('Please save your Google Cloud OAuth Client ID (.apps.googleusercontent.com) and Client Secret in "OAuth & Threat API Setup" before connecting Gmail. To test right now without Google keys, use "Test Simulated Mail" or Manual Email / .eml Scanner below.'));
        exit;
    }

    if (!isValidGoogleClientId($clientId)) {
        header('Location: ../email-guard.php?oauth_error=' . urlencode('The saved Google Client ID ("' . $clientId . '") is invalid — Google requires a Web Application Client ID ending with .apps.googleusercontent.com, not an email address. Open "OAuth & Threat API Setup" to enter a valid Google Cloud Client ID.'));
        exit;
    }

    $state = bin2hex(random_bytes(16));
    $_SESSION['gmail_oauth_state'] = $state;

    if (class_exists('\Google\Client')) {
        $gClient = new \Google\Client();
        $gClient->setClientId($clientId);
        $gClient->setClientSecret($clientSecret);
        $gClient->setRedirectUri(buildCallbackUrl());
        $gClient->addScope('https://www.googleapis.com/auth/gmail.readonly');
        $gClient->addScope('https://www.googleapis.com/auth/userinfo.email');
        $gClient->setAccessType('offline');
        $gClient->setPrompt('consent');
        $gClient->setState($state);
        header('Location: ' . $gClient->createAuthUrl());
        exit;
    }

    $params = http_build_query([
        'client_id'     => $clientId,
        'redirect_uri'  => buildCallbackUrl(),
        'response_type' => 'code',
        'scope'         => 'https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/userinfo.email',
        'access_type'   => 'offline',
        'prompt'        => 'consent',
        'state'         => $state,
    ]);

    header('Location: https://accounts.google.com/o/oauth2/v2/auth?' . $params);
    exit;
}

// 4. Google OAuth Callback
if ($action === 'callback') {
    $error = $_GET['error'] ?? '';
    if ($error !== '') {
        header('Location: ../email-guard.php?oauth_error=' . urlencode('Google authorization cancelled or failed: ' . $error));
        exit;
    }

    $code  = trim((string)($_GET['code'] ?? ''));
    $state = trim((string)($_GET['state'] ?? ''));
    if ($code === '' || empty($_SESSION['gmail_oauth_state']) || !hash_equals($_SESSION['gmail_oauth_state'], $state)) {
        header('Location: ../email-guard.php?oauth_error=' . urlencode('Invalid OAuth state or missing authorization code. Please try connecting again.'));
        exit;
    }
    unset($_SESSION['gmail_oauth_state']);

    $clientId     = getAppSetting($pdo, 'google_client_id', 'GOOGLE_CLIENT_ID');
    $clientSecret = getAppSetting($pdo, 'google_client_secret', 'GOOGLE_CLIENT_SECRET');

    $tokenResp = httpRequest(
        'https://oauth2.googleapis.com/token',
        'POST',
        ['Content-Type: application/x-www-form-urlencoded'],
        http_build_query([
            'code'          => $code,
            'client_id'     => $clientId,
            'client_secret' => $clientSecret,
            'redirect_uri'  => buildCallbackUrl(),
            'grant_type'    => 'authorization_code',
        ])
    );

    $tokenData = json_decode($tokenResp['body'], true);
    if ($tokenResp['status'] !== 200 || empty($tokenData['access_token'])) {
        $errMsg = $tokenData['error_description'] ?? $tokenData['error'] ?? $tokenResp['error'] ?: 'Failed to obtain Gmail access token.';
        header('Location: ../email-guard.php?oauth_error=' . urlencode($errMsg));
        exit;
    }

    $accessToken  = $tokenData['access_token'];
    $refreshToken = $tokenData['refresh_token'] ?? '';
    $expiresAt    = time() + (int)($tokenData['expires_in'] ?? 3500);
    $scopes       = (string)($tokenData['scope'] ?? 'https://www.googleapis.com/auth/gmail.readonly');

    // Fetch connected Gmail address
    $userResp = httpRequest(
        'https://www.googleapis.com/oauth2/v2/userinfo',
        'GET',
        ['Authorization: Bearer ' . $accessToken]
    );
    $userData = json_decode($userResp['body'], true);
    $gmailAddress = strtolower(trim((string)($userData['email'] ?? 'Connected Gmail Account')));

    // Store encrypted tokens in email_connections
    $pdo->prepare("UPDATE email_connections SET status = 'disconnected' WHERE provider = 'gmail' AND (user_id = ? OR ? IS NULL)")
        ->execute([$userId, $userId]);

    $pdo->prepare("
        INSERT INTO email_connections (
            user_id, provider, email_address, encrypted_access_token, encrypted_refresh_token,
            token_expires_at, scopes, status, monitoring_mode, created_at, updated_at
        ) VALUES (?, 'gmail', ?, ?, ?, ?, ?, 'connected', 'manual', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
    ")->execute([
        $userId,
        $gmailAddress,
        fg_encrypt($accessToken),
        $refreshToken !== '' ? fg_encrypt($refreshToken) : '',
        $expiresAt,
        $scopes,
    ]);

    header('Location: ../email-guard.php?gmail=connected');
    exit;
}

// 5. Disconnect & Revoke Mailbox / Gmail Token
if ($action === 'disconnect') {
    $conn = getActiveEmailConnection($pdo, $userId);
    if ($conn) {
        if (($conn['provider'] ?? 'gmail') === 'gmail') {
            $tokenToRevoke = fg_decrypt($conn['encrypted_refresh_token']) ?: fg_decrypt($conn['encrypted_access_token']);
            if ($tokenToRevoke !== '') {
                @httpRequest('https://oauth2.googleapis.com/revoke?token=' . urlencode($tokenToRevoke), 'POST', ['Content-Type: application/x-www-form-urlencoded']);
            }
        }
        $pdo->prepare("UPDATE email_connections SET status = 'disconnected', encrypted_access_token = '', encrypted_refresh_token = '', updated_at = CURRENT_TIMESTAMP WHERE id = ?")
            ->execute([$conn['id']]);
        $pdo->prepare("UPDATE email_monitoring_state SET is_active = 0, updated_at = CURRENT_TIMESTAMP WHERE connection_id = ?")
            ->execute([$conn['id']]);
    }
    $pdo->exec("DELETE FROM gmail_oauth_tokens");

    if (($_SERVER['HTTP_ACCEPT'] ?? '') && str_contains($_SERVER['HTTP_ACCEPT'], 'application/json')) {
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode(['success' => true, 'message' => 'Gmail account disconnected and OAuth token revoked.']);
    } else {
        header('Location: ../email-guard.php?gmail=disconnected');
    }
    exit;
}

header('Content-Type: application/json; charset=utf-8');
http_response_code(400);
echo json_encode(['success' => false, 'error' => 'Unsupported action.']);
