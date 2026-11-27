<?php
/**
 * FraudGuard - Internal Authorized Staff Authentication Portal
 * Protected by server-side RBAC for Administrators and Investigating Officers ONLY.
 * Public citizen navigation never links here.
 */
require_once __DIR__ . '/auth/auth.php';
require_once __DIR__ . '/includes/security.php';

if (!empty($_SESSION['user_id'])) {
    $r = normalizeUserRole($_SESSION['user']['role'] ?? 'citizen');
    header('Location: ' . getDashboardUrlForRole($r));
    exit;
}

$error = '';
$msg = $_GET['msg'] ?? '';

if ($msg === 'admin_required') {
    $error = 'Authorized staff privileges required to access that portal.';
} elseif ($msg === 'access_denied') {
    $error = 'Access denied: Insufficient role clearance.';
}

$csrfToken = fg_csrf_token();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!fg_verify_csrf($_POST['csrf_token'] ?? '')) {
        $error = 'Security token expired. Please refresh and try again.';
    } else {
        $identifier = trim($_POST['identifier'] ?? '');
        $password   = $_POST['password'] ?? '';

        if ($identifier === '' || $password === '') {
            $error = 'Please enter both Staff ID / Email and Security Passkey.';
        } else {
            $result = loginUser($identifier, $password);
            if ($result['success']) {
                $role = normalizeUserRole($result['role'] ?? 'citizen');
                if (!in_array($role, ['admin', 'officer'], true)) {
                    logoutUser();
                    $error = 'Access denied: This internal portal is restricted to Administrators and Investigating Officers.';
                } else {
                    session_regenerate_id(true);
                    header('Location: ' . getDashboardUrlForRole($role));
                    exit;
                }
            } else {
                $error = $result['error'];
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>FraudGuard | SOC Administrator &amp; Staff Authentication Portal</title>

    <link rel="icon" type="image/svg+xml" href="assets/img/favicon.svg">
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&family=Plus+Jakarta+Sans:wght@700;800&display=swap" rel="stylesheet">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css">
    <link rel="stylesheet" href="assets/css/style.css">
    <link rel="stylesheet" href="assets/css/auth.css">
    <style>
        .staff-card {
            position: relative;
            z-index: 2;
            width: 100%;
            max-width: 470px;
            background: rgba(13, 31, 46, 0.92);
            backdrop-filter: blur(20px);
            border: 1px solid rgba(255, 255, 255, 0.14);
            border-radius: 20px;
            box-shadow: 0 32px 80px rgba(0, 0, 0, 0.55);
            padding: 2.6rem 2.25rem;
            color: #F1F5F9;
            overflow: hidden;
            animation: authCardRise 0.5s cubic-bezier(0.16, 1, 0.3, 1);
        }
        .staff-card::before {
            content: '';
            position: absolute;
            top: 0; left: 0; right: 0; height: 4px;
            background: linear-gradient(90deg, #10B981, #0EA5E9, #F59E0B);
        }
        .staff-badge {
            display: inline-flex;
            align-items: center;
            gap: 6px;
            padding: 0.35rem 0.85rem;
            border-radius: 999px;
            background: rgba(245, 158, 11, 0.14);
            border: 1px solid rgba(245, 158, 11, 0.35);
            color: #FCD34D;
            font-size: 0.74rem;
            font-weight: 700;
            letter-spacing: 0.08em;
            text-transform: uppercase;
            margin-bottom: 1.1rem;
        }
        .staff-input {
            background-color: rgba(7, 19, 29, 0.85) !important;
            border: 1.5px solid rgba(255, 255, 255, 0.14) !important;
            color: #FFFFFF !important;
            border-radius: 10px;
            padding: 0.72rem 0.9rem;
            font-size: 0.92rem;
            width: 100%;
        }
        .staff-input:focus {
            border-color: #10B981 !important;
            box-shadow: 0 0 0 3px rgba(16, 185, 129, 0.25) !important;
            outline: none;
        }
    </style>
</head>
<body class="auth-body">
    <div class="auth-bg-grid" aria-hidden="true"></div>

    <div class="staff-card">
        <div class="text-center mb-3">
            <a href="index.php">
                <img src="assets/img/fraudguard-logo-dark.svg" alt="FraudGuard Logo" style="height: 40px; width: auto;">
            </a>
        </div>

        <div class="text-center mb-4">
            <div class="staff-badge">
                <i class="bi bi-shield-lock-fill"></i>
                <span>SOC Administrator &amp; Staff Portal</span>
            </div>
            <h4 class="fw-bold text-white mb-1">Administrator &amp; Officer Command Sign In</h4>
            <p class="small mb-0" style="color: #9AB0BE;">Restricted role-verified portal for SOC Administrators and Investigating Officers</p>
        </div>

        <?php if ($error): ?>
            <div class="p-3 mb-3 rounded-3 small d-flex align-items-start gap-2" style="background: rgba(199, 70, 70, 0.22); border: 1px solid #C74646; color: #FCA5A5;">
                <i class="bi bi-exclamation-octagon-fill mt-1"></i>
                <span><?= htmlspecialchars($error) ?></span>
            </div>
        <?php endif; ?>

        <form method="POST" action="admin-login.php" novalidate>
            <input type="hidden" name="csrf_token" value="<?= e($csrfToken) ?>">

            <div class="mb-3">
                <label for="staffIdentifier" class="form-label small fw-bold text-white mb-1">Administrator ID or Official Email</label>
                <input type="text" id="staffIdentifier" name="identifier" class="staff-input font-monospace"
                       placeholder="e.g. ADMIN-MANGESH or mangesh@fraudguard.in"
                       value="<?= htmlspecialchars($_POST['identifier'] ?? '') ?>" required autocomplete="username">
            </div>

            <div class="mb-3">
                <label for="staffPwd" class="form-label small fw-bold text-white mb-1">Security Passkey / Password</label>
                <div class="auth-input-wrap">
                    <input type="password" name="password" id="staffPwd" class="staff-input" placeholder="••••••••••••" required autocomplete="current-password">
                    <button type="button" class="auth-eye-btn" onclick="toggleStaffPwd()" aria-label="Toggle password visibility" style="color:#9AB0BE;">
                        <i class="bi bi-eye" id="eyeIcon"></i>
                    </button>
                </div>
            </div>

            <button type="submit" class="auth-submit-btn mt-4">
                <i class="bi bi-shield-check me-2"></i>Authenticate Admin / Staff Session
            </button>
        </form>

        <div class="mt-4 p-3 rounded-3 small" style="background: rgba(7,19,29,0.75); border: 1px dashed rgba(255,255,255,0.18); color: #9AB0BE;">
            <div class="fw-bold text-warning mb-1"><i class="bi bi-info-circle me-1"></i>Authorized Command Access</div>
            <div>&bull; Admin (Mangesh Sir): <code class="text-white">mangesh@fraudguard.in</code> / <code class="text-white">ADMIN-MANGESH</code></div>
            <div>&bull; Investigator (Atharv): <code class="text-white">atharv@fraudguard.in</code> / <code class="text-white">OFFICER-ATHARV</code></div>
        </div>

        <div class="text-center mt-3 pt-3 border-top" style="border-color: rgba(255,255,255,0.12) !important;">
            <a href="login.php" class="text-decoration-none small" style="color: #9AB0BE;">
                <i class="bi bi-arrow-left me-1"></i>Citizen &amp; Officer Sign In
            </a>
        </div>
    </div>

    <script>
    function toggleStaffPwd() {
        const inp = document.getElementById('staffPwd');
        const eye = document.getElementById('eyeIcon');
        if (inp.type === 'password') {
            inp.type = 'text';
            eye.className = 'bi bi-eye-slash';
        } else {
            inp.type = 'password';
            eye.className = 'bi bi-eye';
        }
    }
    </script>
</body>
</html>
