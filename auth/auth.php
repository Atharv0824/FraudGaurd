<?php
/**
 * FraudGuard - Authentication & Authorization Core Engine
 * Manages User Sessions, Role-Based Access Control, and Admin Separation
 */
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../config/constants.php';

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

/**
 * Initialize and verify users table in SQLite/MySQL
 */
function initUsersTable(): void {
    $pdo = getDB();
    $pdo->exec("
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name VARCHAR(128) NOT NULL,
            email VARCHAR(160) NOT NULL UNIQUE,
            username VARCHAR(64) NULL,
            password VARCHAR(255) NOT NULL,
            role VARCHAR(32) NOT NULL DEFAULT 'user',
            avatar VARCHAR(8) NOT NULL DEFAULT 'U',
            department VARCHAR(128) NULL DEFAULT 'General',
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            last_login DATETIME NULL
        );

        CREATE TABLE IF NOT EXISTS user_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            action VARCHAR(64) NOT NULL,
            ip_address VARCHAR(45),
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );
    ");

    // Ensure department, phone, location, account_status columns exist
    $extraUserCols = [
        'username'       => "ALTER TABLE users ADD COLUMN username VARCHAR(64) NULL",
        'department'     => "ALTER TABLE users ADD COLUMN department VARCHAR(128) NULL DEFAULT 'General'",
        'phone'          => "ALTER TABLE users ADD COLUMN phone VARCHAR(32) NULL",
        'location'       => "ALTER TABLE users ADD COLUMN location VARCHAR(160) NULL",
        'account_status' => "ALTER TABLE users ADD COLUMN account_status VARCHAR(32) NOT NULL DEFAULT 'active'",
    ];
    foreach ($extraUserCols as $col => $sql) {
        try {
            $pdo->query("SELECT {$col} FROM users LIMIT 1");
        } catch (Throwable $e) {
            try { $pdo->exec($sql); } catch (Throwable $e2) {}
        }
    }

    // Seed Admin account (Mangesh Sir) if no admin exists
    $adminUser = $pdo->query("SELECT * FROM users WHERE role = 'admin' LIMIT 1")->fetch();
    if (!$adminUser) {
        $adminHash = password_hash('Mangesh@2026', PASSWORD_BCRYPT);
        $pdo->prepare("
            INSERT INTO users (name, email, username, password, role, avatar, department, location, account_status) 
            VALUES (?, ?, ?, ?, 'admin', 'M', 'National SOC Command', 'Mumbai HQ', 'active')
        ")->execute(['Mangesh Sir', 'mangesh@fraudguard.in', 'ADMIN-MANGESH', $adminHash]);
    }

    // Seed default Investigator account (Atharv) if no officers exist
    $hasOfficer = (int)$pdo->query("SELECT COUNT(*) FROM officers")->fetchColumn();
    if ($hasOfficer === 0) {
        $offStmt = $pdo->prepare("SELECT * FROM users WHERE LOWER(email) = 'atharv@fraudguard.in' LIMIT 1");
        $offStmt->execute();
        $offRow = $offStmt->fetch();
        if (!$offRow) {
            $pdo->prepare("
                INSERT INTO users (name, email, username, password, role, avatar, department, phone, location, account_status)
                VALUES (?, ?, ?, ?, 'officer', 'A', ?, ?, ?, 'active')
            ")->execute([
                'Atharv', 'atharv@fraudguard.in', 'OFFICER-ATHARV',
                password_hash('Atharv@2026', PASSWORD_BCRYPT),
                'Cyber Fraud Investigation Unit', '+91 98200 11201', 'Mumbai / Maharashtra'
            ]);
            $uid = (int)$pdo->lastInsertId();
        } else {
            $uid = (int)$offRow['id'];
        }
        $pdo->prepare("
            INSERT INTO officers (user_id, officer_code, designation, department, service_area, availability, max_active_cases)
            VALUES (?, 'OFFICER-ATHARV', 'Senior Cyber Crime Investigator', 'Cyber Fraud Investigation Unit', 'Mumbai / Maharashtra', 'available', 12)
        ")->execute([$uid]);
    }

    // Seed default Citizen account (Yash) if no citizens exist
    $hasCitizen = (int)$pdo->query("SELECT COUNT(*) FROM users WHERE LOWER(role) IN ('citizen', 'user')")->fetchColumn();
    if ($hasCitizen === 0) {
        $pdo->prepare("
            INSERT INTO users (name, email, username, password, role, avatar, department, phone, location, account_status)
            VALUES (?, ?, ?, ?, 'citizen', 'Y', 'Registered Citizen', ?, ?, 'active')
        ")->execute(['Yash', 'yash@fraudguard.in', 'CITIZEN-YASH', password_hash('Yash@2026', PASSWORD_BCRYPT), '+91 98190 44100', 'Mumbai, Maharashtra']);
    }
}

initUsersTable();

/**
 * Normalize legacy 'user' role to 'citizen' cleanly
 */
function normalizeUserRole(?string $role): string {
    $r = strtolower(trim((string)$role));
    if ($r === 'admin') return 'admin';
    if ($r === 'officer') return 'officer';
    return 'citizen';
}

function getDashboardUrlForRole(string $role): string {
    return match (normalizeUserRole($role)) {
        'admin'   => 'dashboard.php',
        'officer' => 'officer-dashboard.php',
        default   => 'citizen-dashboard.php',
    };
}

/**
 * Enforce authentication: redirects to login if not authenticated
 */
function requireLogin(string $redirect = 'login.php'): array {
    if (empty($_SESSION['user_id'])) {
        $target = urlencode($_SERVER['REQUEST_URI'] ?? 'dashboard.php');
        header("Location: {$redirect}?msg=auth_required&redirect={$target}");
        exit;
    }
    return $_SESSION['user'] ?? [];
}

/**
 * Enforce Role-Based Access Control on Web Pages
 */
function requireRole(array $allowedRoles, string $loginRedirect = 'login.php'): array {
    $user = requireLogin($loginRedirect);
    $role = normalizeUserRole($user['role'] ?? 'citizen');
    if (!in_array($role, $allowedRoles, true)) {
        header('Location: ' . getDashboardUrlForRole($role) . '?msg=unauthorized_area');
        exit;
    }
    return $user;
}

/**
 * Enforce Role-Based Access Control on JSON API Endpoints
 */
function requireApiRole(array $allowedRoles): array {
    $user = currentUser();
    if (!$user) {
        http_response_code(401);
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode(['success' => false, 'error' => 'Authentication required. Please sign in.']);
        exit;
    }
    $role = normalizeUserRole($user['role'] ?? 'citizen');
    if (!in_array($role, $allowedRoles, true)) {
        http_response_code(403);
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode(['success' => false, 'error' => 'Access denied: insufficient role permissions.']);
        exit;
    }
    return $user;
}

/**
 * Enforce Authenticated User Session (any valid role) on JSON API Endpoints
 */
function requireApiLogin(): array {
    $user = currentUser();
    if (!$user) {
        http_response_code(401);
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode(['success' => false, 'error' => 'Authentication required. Please sign in to use this feature.']);
        exit;
    }
    return $user;
}

/**
 * Enforce Admin authentication: redirects to admin login if not admin
 */
function requireAdmin(string $redirect = 'admin-login.php'): array {
    if (empty($_SESSION['user_id'])) {
        header("Location: {$redirect}?msg=admin_required");
        exit;
    }
    if (($_SESSION['user']['role'] ?? '') !== 'admin') {
        header("Location: {$redirect}?msg=access_denied");
        exit;
    }
    return $_SESSION['user'] ?? [];
}

/**
 * Returns current user or null
 */
function currentUser(): ?array {
    return !empty($_SESSION['user_id']) ? ($_SESSION['user'] ?? null) : null;
}

/**
 * Login a user or admin by identifier (email or username) and password
 */
function loginUser(string $identifier, string $password, ?string $requiredRole = null): array {
    $pdo = getDB();
    $ident = trim($identifier);

    // Support login by email OR username (e.g. ADMIN-SOC-01 or admin@fraudguard.in)
    $stmt = $pdo->prepare("SELECT * FROM users WHERE LOWER(email) = LOWER(?) OR LOWER(username) = LOWER(?) LIMIT 1");
    $stmt->execute([$ident, $ident]);
    $row = $stmt->fetch();

    if (!$row) {
        return ['success' => false, 'error' => 'No account found with this ID or Email.'];
    }

    if (($row['account_status'] ?? 'active') !== 'active') {
        return ['success' => false, 'error' => 'This account is currently suspended or inactive. Contact Administrator.'];
    }

    $passwordValid = password_verify($password, $row['password']);

    if (!$passwordValid) {
        return ['success' => false, 'error' => 'Incorrect password. Please verify and try again.'];
    }

    $normalizedRole = normalizeUserRole($row['role']);

    // Role check if logging in via role-specific portal
    if ($requiredRole !== null && $normalizedRole !== $requiredRole) {
        if ($requiredRole === 'admin') {
            return ['success' => false, 'error' => 'Access denied: This portal is strictly restricted to SOC Administrators.'];
        }
    }

    // Update last login
    $pdo->prepare("UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?")->execute([$row['id']]);

    // Log session audit
    $pdo->prepare("INSERT INTO user_sessions (user_id, action, ip_address) VALUES (?, 'LOGIN', ?)")
        ->execute([$row['id'], $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1']);

    $_SESSION['user_id'] = $row['id'];
    $_SESSION['user']    = [
        'id'         => (int)$row['id'],
        'name'       => $row['name'],
        'email'      => $row['email'],
        'username'   => $row['username'] ?? '',
        'role'       => $normalizedRole,
        'department' => $row['department'] ?? 'General',
        'phone'      => $row['phone'] ?? '',
        'location'   => $row['location'] ?? '',
        'avatar'     => strtoupper(substr($row['name'], 0, 1)),
    ];

    return ['success' => true, 'role' => $normalizedRole, 'user' => $_SESSION['user']];
}

/**
 * Register a new citizen user
 */
function registerUser(string $name, string $email, string $password, string $phone = '', string $location = ''): array {
    $pdo = getDB();
    $name = trim($name);
    $email = strtolower(trim($email));
    $phone = trim($phone);
    $location = trim($location);

    // Check duplicate
    $exists = $pdo->prepare("SELECT id FROM users WHERE LOWER(email) = ? LIMIT 1");
    $exists->execute([$email]);
    if ($exists->fetch()) {
        return ['success' => false, 'error' => 'An account with this email address already exists.'];
    }

    $hash = password_hash($password, PASSWORD_BCRYPT);
    $avatar = strtoupper(substr($name, 0, 1));
    $username = 'CITIZEN-' . strtoupper(bin2hex(random_bytes(3)));
    $stmt = $pdo->prepare("
        INSERT INTO users (name, email, username, password, role, avatar, department, phone, location, account_status)
        VALUES (?, ?, ?, ?, 'citizen', ?, 'Registered Citizen', ?, ?, 'active')
    ");
    $stmt->execute([$name, $email, $username, $hash, $avatar, $phone ?: null, $location ?: null]);

    // Auto-login new citizen user
    $newId = (int)$pdo->lastInsertId();
    $_SESSION['user_id'] = $newId;
    $_SESSION['user'] = [
        'id'         => $newId,
        'name'       => $name,
        'email'      => $email,
        'username'   => $username,
        'role'       => 'citizen',
        'department' => 'Registered Citizen',
        'phone'      => $phone,
        'location'   => $location,
        'avatar'     => $avatar
    ];

    // Notify admins of new citizen registration
    $admins = $pdo->query("SELECT id FROM users WHERE role = 'admin'")->fetchAll(PDO::FETCH_COLUMN);
    $notifStmt = $pdo->prepare("
        INSERT INTO notifications (recipient_id, notification_type, title, message, is_read, created_at)
        VALUES (?, 'NEW_CITIZEN_REGISTERED', 'New Citizen Registered', ?, 0, CURRENT_TIMESTAMP)
    ");
    foreach ($admins as $admId) {
        $notifStmt->execute([(int)$admId, "New citizen account created: {$name} ({$email})."]);
    }

    return ['success' => true, 'role' => 'citizen', 'user' => $_SESSION['user']];
}

/**
 * Logout current user
 */
function logoutUser(): void {
    if (!empty($_SESSION['user_id'])) {
        $pdo = getDB();
        $pdo->prepare("INSERT INTO user_sessions (user_id, action, ip_address) VALUES (?, 'LOGOUT', ?)")
            ->execute([$_SESSION['user_id'], $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1']);
    }
    session_unset();
    session_destroy();
}
