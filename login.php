<?php
/**
 * FraudGuard - Portal Authentication (Citizen & Investigating Officer Sign-In / Citizen Registration)
 * Direct password authentication (OTP login removed as requested).
 * No public Administrator Login button is exposed here; Admins sign in via internal admin-login.php.
 */
require_once __DIR__ . '/auth/auth.php';
require_once __DIR__ . '/includes/security.php';

// Handle logout
if (isset($_GET['logout'])) {
    logoutUser();
    header('Location: login.php');
    exit;
}

// Already logged in -> redirect cleanly to role dashboard
if (!empty($_SESSION['user_id'])) {
    header('Location: ' . getDashboardUrlForRole($_SESSION['user']['role'] ?? 'citizen'));
    exit;
}

$mode    = ($_GET['mode'] ?? 'login') === 'register' ? 'register' : 'login';
$error   = '';
$msg     = $_GET['msg'] ?? '';

if ($msg === 'auth_required') {
    $error = 'Please sign in to access your portal and track cases.';
}

$csrfToken = fg_csrf_token();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!fg_verify_csrf($_POST['csrf_token'] ?? '')) {
        $error = 'Security session expired. Please refresh and try again.';
    } elseif ($mode === 'login') {
        $identifier = trim((string)($_POST['email'] ?? $_POST['identifier'] ?? ''));
        $password   = (string)($_POST['password'] ?? '');
        $result = loginUser($identifier, $password);
        if ($result['success']) {
            if (($result['role'] ?? 'citizen') === 'admin') {
                // Admins must authenticate via internal staff channel, never public login form
                logoutUser();
                $error = 'Administrators must authenticate via the internal staff command portal.';
            } else {
                session_regenerate_id(true);
                $defaultTarget = getDashboardUrlForRole($result['role'] ?? 'citizen');
                $redirect = (!empty($_GET['redirect']) && str_starts_with($_GET['redirect'], '/')) ? $_GET['redirect'] : $defaultTarget;
                header('Location: ' . $redirect);
                exit;
            }
        } else {
            $error = $result['error'];
        }
    } else {
        // Citizen Registration
        $name     = trim($_POST['name'] ?? '');
        $email    = trim($_POST['email'] ?? '');
        $phone    = trim($_POST['phone'] ?? '');
        $location = trim($_POST['location'] ?? '');
        $password = $_POST['password'] ?? '';
        $confirm  = $_POST['confirm'] ?? '';

        if (strlen($name) < 2) {
            $error = 'Please enter your full name.';
        } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            $error = 'Please enter a valid email address.';
        } elseif (strlen($password) < 8) {
            $error = 'Password must be at least 8 characters.';
        } elseif (array_key_exists('confirm', $_POST) && $password !== $confirm) {
            $error = 'Passwords do not match.';
        } else {
            $result = registerUser($name, $email, $password, $phone, $location);
            if ($result['success']) {
                session_regenerate_id(true);
                header('Location: ' . getDashboardUrlForRole('citizen'));
                exit;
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
    <meta name="csrf-token" content="<?= e($csrfToken) ?>">
    <title>FraudGuard | <?= $mode === 'login' ? 'Portal Sign In' : 'Create Citizen Account' ?></title>

    <link rel="icon" type="image/svg+xml" href="assets/img/favicon.svg">
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&family=Plus+Jakarta+Sans:wght@700;800&display=swap" rel="stylesheet">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css">
    <link rel="stylesheet" href="assets/css/style.css">
    <link rel="stylesheet" href="assets/css/auth.css">
</head>
<body class="auth-body">
    <div class="auth-bg-grid" aria-hidden="true"></div>

    <div class="auth-wrapper">
        <!-- Left Futuristic Identity Panel -->
        <div class="auth-left">
            <div>
                <div class="mb-4">
                    <a href="index.php" aria-label="Return to FraudGuard Home">
                        <img src="assets/img/fraudguard-logo-dark.svg" alt="FraudGuard Logo" style="height: 38px; width: auto;">
                    </a>
                </div>

                <h2 class="auth-left-headline">Digital Safety &amp; Real-Time Case Workspace</h2>
                <p class="auth-left-sub">
                    Sign in to submit digital fraud complaints, view assigned investigating officers, manage active case investigations, and track live resolution updates.
                </p>

                <div class="auth-feature-list">
                    <div class="auth-feature-item">
                        <div class="auth-feat-icon"><i class="bi bi-shield-lock-fill"></i></div>
                        <div>
                            <div class="auth-feat-title">Role-Routed Workspace Access</div>
                            <div class="auth-feat-desc">Automatically routes Citizens to My Requests and Investigators to the Officer Workspace</div>
                        </div>
                    </div>
                    <div class="auth-feature-item">
                        <div class="auth-feat-icon"><i class="bi bi-person-badge-fill"></i></div>
                        <div>
                            <div class="auth-feat-title">Direct Officer Assignment</div>
                            <div class="auth-feat-desc">Cases submitted by Citizens are assigned by Admin to verified Investigating Officers</div>
                        </div>
                    </div>
                    <div class="auth-feature-item">
                        <div class="auth-feat-icon"><i class="bi bi-bell-fill"></i></div>
                        <div>
                            <div class="auth-feat-title">Instant Resolution Updates</div>
                            <div class="auth-feat-desc">Live status history, uploaded evidence, and resolution reports synced in real time</div>
                        </div>
                    </div>
                </div>
            </div>

            <div class="auth-stat-row">
                <div>
                    <div class="auth-stat-val">1930</div>
                    <div class="auth-stat-lbl">National Helpline</div>
                </div>
                <div>
                    <div class="auth-stat-val">RBAC</div>
                    <div class="auth-stat-lbl">Role Isolation</div>
                </div>
                <div>
                    <div class="auth-stat-val">24&times;7</div>
                    <div class="auth-stat-lbl">Live Case Sync</div>
                </div>
            </div>
        </div>

        <!-- Right Sign-In / Register Panel -->
        <div class="auth-right">
            <div class="auth-form-box">
                <div class="d-lg-none mb-4 text-center">
                    <a href="index.php">
                        <img src="assets/img/fraudguard-logo.svg" alt="FraudGuard Logo" style="height: 34px; width: auto;">
                    </a>
                </div>

                <div class="auth-tabs" role="tablist">
                    <a href="login.php?mode=login" class="auth-tab <?= $mode === 'login' ? 'active' : '' ?>">Portal Sign In</a>
                    <a href="login.php?mode=register" class="auth-tab <?= $mode === 'register' ? 'active' : '' ?>">Create Account</a>
                </div>

                <?php if ($error): ?>
                    <div class="auth-alert auth-alert-error" role="alert">
                        <i class="bi bi-exclamation-triangle-fill mt-1"></i>
                        <span><?= htmlspecialchars($error) ?></span>
                    </div>
                <?php endif; ?>

                <?php if ($mode === 'login'): ?>
                    <h4 class="auth-form-title">Sign In to FraudGuard</h4>
                    <p class="auth-form-sub">Enter your Citizen or Investigating Officer email / ID and password.</p>

                    <form id="form-portal-login" method="POST" action="login.php?mode=login" novalidate>
                        <input type="hidden" name="csrf_token" value="<?= e($csrfToken) ?>">
                        <div class="auth-field-group">
                            <label for="login-identifier" class="auth-label">Email Address or User ID</label>
                            <input type="text" id="login-identifier" name="email" class="auth-input"
                                   placeholder="citizen@fraudguard.in or investigator@fraudguard.in"
                                   value="<?= htmlspecialchars($_POST['email'] ?? '') ?>" required autocomplete="username">
                        </div>
                        <div class="auth-field-group">
                            <label for="authPassword" class="auth-label">Password</label>
                            <div class="auth-input-wrap">
                                <input type="password" name="password" id="authPassword" class="auth-input" placeholder="••••••••" required autocomplete="current-password">
                                <button type="button" class="auth-eye-btn" onclick="togglePwd('authPassword', this)" aria-label="Toggle password visibility">
                                    <i class="bi bi-eye"></i>
                                </button>
                            </div>
                        </div>
                        <button type="submit" class="auth-submit-btn mt-2">
                            <i class="bi bi-box-arrow-in-right me-2"></i>Sign In
                        </button>
                    </form>

                <?php else: ?>
                    <h4 class="auth-form-title">Create Citizen Account</h4>
                    <p class="auth-form-sub">Register to submit fraud cases, track assigned cyber officers, and receive live updates.</p>

                    <form method="POST" action="login.php?mode=register" novalidate>
                        <input type="hidden" name="csrf_token" value="<?= e($csrfToken) ?>">
                        <div class="auth-field-group">
                            <label class="auth-label">Full Name</label>
                            <input type="text" name="name" class="auth-input" placeholder="e.g. Rahul Mehta"
                                   value="<?= htmlspecialchars($_POST['name'] ?? '') ?>" required>
                        </div>
                        <div class="row g-2">
                            <div class="col-6 auth-field-group">
                                <label class="auth-label">Mobile Number</label>
                                <input type="tel" name="phone" class="auth-input" placeholder="+91 98XXX XXXXX"
                                       value="<?= htmlspecialchars($_POST['phone'] ?? '') ?>">
                            </div>
                            <div class="col-6 auth-field-group">
                                <label class="auth-label">City / State</label>
                                <input type="text" name="location" class="auth-input" placeholder="e.g. Mumbai"
                                       value="<?= htmlspecialchars($_POST['location'] ?? '') ?>">
                            </div>
                        </div>
                        <div class="auth-field-group">
                            <label class="auth-label">Email Address</label>
                            <input type="email" name="email" class="auth-input" placeholder="rahul@example.com"
                                   value="<?= htmlspecialchars($_POST['email'] ?? '') ?>" required autocomplete="email">
                        </div>
                        <div class="auth-field-group">
                            <label class="auth-label">Password (8+ chars)</label>
                            <div class="auth-input-wrap">
                                <input type="password" name="password" id="authPassword" class="auth-input" placeholder="••••••••" minlength="8" required>
                                <button type="button" class="auth-eye-btn" onclick="togglePwd('authPassword', this)" aria-label="Toggle password visibility">
                                    <i class="bi bi-eye"></i>
                                </button>
                            </div>
                        </div>
                        <div class="auth-field-group">
                            <label class="auth-label">Confirm Password</label>
                            <div class="auth-input-wrap">
                                <input type="password" name="confirm" id="authConfirm" class="auth-input" placeholder="••••••••" minlength="8" required>
                                <button type="button" class="auth-eye-btn" onclick="togglePwd('authConfirm', this)" aria-label="Toggle confirm password visibility">
                                    <i class="bi bi-eye"></i>
                                </button>
                            </div>
                        </div>
                        <button type="submit" class="auth-submit-btn mt-2">
                            <i class="bi bi-person-plus me-2"></i>Create Citizen Account
                        </button>
                    </form>
                <?php endif; ?>

                <div class="auth-divider"><span>public services</span></div>

                <a href="index.php#report-section" class="auth-guest-btn">
                    <i class="bi bi-shield-exclamation me-2 text-danger"></i>File a Report Without Signing In
                </a>

                <div class="auth-footer-note">
                    <?php if ($mode === 'login'): ?>
                        New citizen here? <a href="login.php?mode=register">Create Citizen Account</a>
                    <?php else: ?>
                        Already registered? <a href="login.php?mode=login">Sign In</a>
                    <?php endif; ?>
                </div>

                <div class="auth-security-badges">
                    <span><i class="bi bi-lock-fill"></i> TLS Encrypted</span>
                    <span><i class="bi bi-shield-check"></i> Bcrypt Auth</span>
                    <span><i class="bi bi-person-check"></i> Role Isolated</span>
                </div>
            </div>
        </div>
    </div>

    <script>
    function togglePwd(id, btn) {
        const input = document.getElementById(id);
        const icon  = btn.querySelector('i');
        if (input.type === 'password') {
            input.type = 'text';
            icon.className = 'bi bi-eye-slash';
        } else {
            input.type = 'password';
            icon.className = 'bi bi-eye';
        }
    }
    </script>
</body>
</html>
