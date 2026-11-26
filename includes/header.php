<?php
/**
 * FraudGuard - Header Navigation Template
 * Clean Enterprise Cybersecurity Product Architecture
 */
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../config/constants.php';
require_once __DIR__ . '/../includes/security.php';
require_once __DIR__ . '/../auth/auth.php';

$currentPage = basename($_SERVER['PHP_SELF'] ?? 'index.php');
$user = currentUser();
$isAuth = !empty($user);
$userRole = $isAuth ? normalizeUserRole($user['role'] ?? 'citizen') : '';
$isAdmin = $isAuth && ($userRole === 'admin');
$isOfficer = $isAuth && ($userRole === 'officer');
$isCitizen = $isAuth && ($userRole === 'citizen');
$portalUrl = $isAuth ? getDashboardUrlForRole($userRole) : 'login.php';
$portalLabel = $isAdmin ? 'Admin Console' : ($isOfficer ? 'Officer Workspace' : ($isCitizen ? 'My Requests' : 'Portal Login'));
$roleTitle = $isAdmin ? 'Administrator' : ($isOfficer ? 'Field Officer' : 'Citizen');
$roleBadgeText = $isAdmin ? 'LEVEL 3 ADMIN' : ($isOfficer ? 'ASSIGNED OFFICER' : 'VERIFIED CITIZEN');
$unreadNotifCount = 0;
if ($isAuth) {
    try {
        $notifStmt = getDB()->prepare("SELECT COUNT(*) FROM notifications WHERE recipient_id = ? AND is_read = 0");
        $notifStmt->execute([(int)$user['id']]);
        $unreadNotifCount = (int)$notifStmt->fetchColumn();
    } catch (Throwable $e) {
        $unreadNotifCount = 0;
    }
}
$detectionPages = [
    'fraud-detection.php', 'email-guard.php', 'qr-scanner.php',
    'url-checker.php', 'phone-upi-checker.php', 'image-analyzer.php',
    'detection-history.php', 'admin-threat-intel.php'
];
$isDetectionPage = in_array($currentPage, $detectionPages, true);
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="csrf-token" content="<?= e(fg_csrf_token()) ?>">
    <title><?= APP_NAME ?> — <?= APP_TAGLINE ?></title>
    <meta name="description" content="Official Indian digital fraud prevention, real-time SOC incident monitoring, and public incident intake system. Check suspicious messages, UPI IDs, and report fraud.">
    
    <!-- Original Favicon -->
    <link rel="icon" type="image/svg+xml" href="assets/img/favicon.svg">
    <link rel="alternate icon" href="assets/img/favicon.svg">
    
    <!-- Google Fonts: Plus Jakarta Sans, Inter & JetBrains Mono -->
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&family=Plus+Jakarta+Sans:wght@600;700;800&display=swap" rel="stylesheet">
    
    <!-- Bootstrap 5.3 CSS -->
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    
    <!-- Bootstrap Icons -->
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css">
    
    <!-- Chart.js -->
    <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
    
    <!-- FraudGuard Custom Cybersecurity Theme -->
    <link rel="stylesheet" href="assets/css/style.css">
    <script>
    (function(){
        var reduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
        var seen = false;
        try { seen = sessionStorage.getItem('fg_intro_seen') === '1'; } catch(e) {}
        if (reduced || seen) { document.documentElement.classList.add('fg-intro-skip'); }
    })();
    </script>
</head>
<body class="fg-body">

<?php if ($currentPage === 'index.php'): ?>
<!-- Extraordinary Cinematic Opening Experience (Plays once per session, accessible & skippable) -->
<div id="fg-cinematic-intro" class="fg-intro-overlay" role="dialog" aria-modal="true" aria-label="FraudGuard Platform Introduction">
    <canvas id="fg-intro-canvas" class="fg-intro-canvas" aria-hidden="true"></canvas>
    <div class="fg-intro-aurora fg-intro-aurora-a" aria-hidden="true"></div>
    <div class="fg-intro-aurora fg-intro-aurora-b" aria-hidden="true"></div>
    <div class="fg-intro-grid" aria-hidden="true"></div>

    <button type="button" id="fg-intro-skip" class="fg-intro-skip-btn" aria-label="Skip opening introduction">
        <span>Skip Intro</span>
        <i class="bi bi-arrow-right ms-1"></i>
    </button>

    <div class="fg-intro-stage">
        <!-- Geometric 3D Wireframe Emblem + Logo Reveal -->
        <div class="fg-intro-emblem" aria-hidden="true">
            <svg viewBox="0 0 180 180" class="fg-intro-svg">
                <defs>
                    <linearGradient id="fgShieldGrad" x1="0%" y1="0%" x2="100%" y2="100%">
                        <stop offset="0%" stop-color="#34D399"/>
                        <stop offset="55%" stop-color="#0EA5E9"/>
                        <stop offset="100%" stop-color="#10B981"/>
                    </linearGradient>
                </defs>
                <circle cx="90" cy="90" r="80" class="fg-intro-ring fg-intro-ring-1"/>
                <circle cx="90" cy="90" r="64" class="fg-intro-ring fg-intro-ring-2"/>
                <polygon points="90,18 148,50 148,114 90,148 32,114 32,50" class="fg-intro-hex"/>
                <path d="M90 36 L132 54 V92 C132 119 113 137 90 145 C67 137 48 119 48 92 V54 Z"
                      fill="rgba(16,185,129,0.12)" stroke="url(#fgShieldGrad)" stroke-width="2.5" class="fg-intro-shield-path"/>
                <path d="M74 91 L86 103 L110 77" fill="none" stroke="#6EE7B7" stroke-width="4" stroke-linecap="round" stroke-linejoin="round" class="fg-intro-check"/>
            </svg>
        </div>

        <div class="fg-intro-kicker">
            <span class="fg-intro-dot"></span>
            <span>NEXT-GENERATION CITIZEN CYBER DEFENSE</span>
        </div>

        <h1 class="fg-intro-title">
            Fraud<span>Guard</span> Sentinel
        </h1>

        <p class="fg-intro-subtitle">
            Real-Time Digital Fraud Detection &bull; Verified Officer Response &bull; Zero-Trust Protection
        </p>

        <!-- Genuine Resource Load Progress Bar -->
        <div class="fg-intro-progress-wrap">
            <div class="fg-intro-progress-meta">
                <span id="fg-intro-status">Initializing security modules...</span>
                <span id="fg-intro-pct" class="font-monospace">0%</span>
            </div>
            <div class="fg-intro-progress-track">
                <div id="fg-intro-progress-fill" class="fg-intro-progress-fill"></div>
            </div>
        </div>
    </div>
</div>
<?php endif; ?>

<!-- Scroll Progress Bar & Subtle Page Transition Bar -->
<div class="fg-scroll-progress" id="fg-scroll-progress" aria-hidden="true"></div>
<div class="fg-page-loader" id="fg-page-loader" aria-hidden="true">
    <div class="fg-page-loader-bar"></div>
</div>

<!-- Main Brand Navigation Bar (sticky-top placed on outer header so it sticks across the viewport) -->
<header class="sticky-top" style="z-index: 1030;">
    <nav class="navbar navbar-expand-xl navbar-fg py-2" id="main-nav">
        <div class="container-fluid px-3 px-lg-4">
            <!-- Brand Logo -->
            <a class="navbar-brand d-flex align-items-center me-2 me-xxl-4 py-0" href="index.php" title="FraudGuard Digital Defense">
                <img src="assets/img/fraudguard-logo-dark.svg" alt="FraudGuard Logo" class="navbar-brand-img">
            </a>

            <!-- Mobile Toggler -->
            <button class="navbar-toggler border-0 text-white p-1" type="button" data-bs-toggle="collapse" data-bs-target="#navbarContent" aria-controls="navbarContent" aria-expanded="false" aria-label="Toggle navigation">
                <i class="bi bi-list fs-2 text-white"></i>
            </button>

            <!-- Navigation Links & User Controls -->
            <div class="collapse navbar-collapse" id="navbarContent">
                <!-- Left Nav Links - single-line at xl+ desktop, clean drawer below 1200px -->
                <ul class="navbar-nav me-auto mb-2 mb-xl-0 align-items-xl-center gap-xl-1">
                    <li class="nav-item">
                        <a class="nav-link-fg <?= $currentPage === 'index.php' ? 'active' : '' ?>" href="index.php">
                            <i class="bi bi-house-door me-1"></i>Home
                        </a>
                    </li>
                    <li class="nav-item">
                        <a class="nav-link-fg" href="index.php#check-fraud">
                            <i class="bi bi-shield-check me-1"></i>Verify Scam
                        </a>
                    </li>
                    <li class="nav-item dropdown">
                        <a class="nav-link-fg dropdown-toggle <?= $isDetectionPage ? 'active' : '' ?>" href="fraud-detection.php" id="detectionNavDropdown" role="button" data-bs-toggle="dropdown" aria-expanded="false">
                            <i class="bi bi-cpu me-1 text-warning"></i>Detection Centre
                        </a>
                        <ul class="dropdown-menu shadow-sm border-0 py-2" aria-labelledby="detectionNavDropdown" style="min-width: 245px; border-radius: 10px;">
                            <li>
                                <a class="dropdown-item py-2 small fw-semibold d-flex align-items-center gap-2" href="fraud-detection.php">
                                    <i class="bi bi-grid-1x2 text-primary"></i>Fraud Detection Hub
                                </a>
                            </li>
                            <li><hr class="dropdown-divider my-1"></li>
                            <li>
                                <a class="dropdown-item py-2 small d-flex align-items-center gap-2" href="email-guard.php">
                                    <i class="bi bi-envelope-exclamation text-danger"></i>Gmail &amp; Email Scanner
                                </a>
                            </li>
                            <li>
                                <a class="dropdown-item py-2 small d-flex align-items-center gap-2" href="qr-scanner.php">
                                    <i class="bi bi-qr-code-scan text-primary"></i>QR Code Fraud Detector
                                </a>
                            </li>
                            <li>
                                <a class="dropdown-item py-2 small d-flex align-items-center gap-2" href="url-checker.php">
                                    <i class="bi bi-link-45deg text-warning"></i>URL &amp; Website Inspector
                                </a>
                            </li>
                            <li>
                                <a class="dropdown-item py-2 small d-flex align-items-center gap-2" href="phone-upi-checker.php">
                                    <i class="bi bi-telephone-x text-danger"></i>Phone &amp; UPI Checker
                                </a>
                            </li>
                            <li>
                                <a class="dropdown-item py-2 small d-flex align-items-center gap-2" href="image-analyzer.php">
                                    <i class="bi bi-image text-success"></i>Payment Screenshot OCR
                                </a>
                            </li>
                            <li><hr class="dropdown-divider my-1"></li>
                            <li>
                                <a class="dropdown-item py-2 small d-flex align-items-center gap-2" href="detection-history.php">
                                    <i class="bi bi-clock-history text-secondary"></i>Detection History
                                </a>
                            </li>
                            <?php if ($isAdmin): ?>
                                <li>
                                    <a class="dropdown-item py-2 small fw-semibold d-flex align-items-center gap-2 text-danger" href="admin-threat-intel.php">
                                        <i class="bi bi-shield-lock-fill"></i>Admin Threat Intelligence
                                    </a>
                                </li>
                            <?php endif; ?>
                        </ul>
                    </li>
                    <li class="nav-item">
                        <a class="nav-link-fg" href="index.php#report-section">
                            <i class="bi bi-file-earmark-plus me-1"></i>Report Incident
                        </a>
                    </li>
                    <li class="nav-item">
                        <a class="nav-link-fg <?= $currentPage === 'track.php' ? 'active' : '' ?>" href="track.php">
                            <i class="bi bi-search me-1"></i>Track Docket
                        </a>
                    </li>
                    <li class="nav-item">
                        <a class="nav-link-fg <?= in_array($currentPage, ['dashboard.php', 'officer-dashboard.php', 'citizen-dashboard.php'], true) ? 'active' : '' ?>" href="<?= htmlspecialchars($portalUrl) ?>">
                            <i class="bi bi-speedometer2 me-1"></i><?= htmlspecialchars($portalLabel) ?>
                            <?php if ($unreadNotifCount > 0): ?>
                                <span class="badge bg-danger rounded-pill ms-1" style="font-size:0.68rem;"><?= $unreadNotifCount ?></span>
                            <?php endif; ?>
                        </a>
                    </li>
                    <li class="nav-item">
                        <a class="nav-link-fg <?= $currentPage === 'analytics.php' ? 'active' : '' ?>" href="analytics.php">
                            <i class="bi bi-graph-up me-1"></i>Threat Analytics
                        </a>
                    </li>
                </ul>

                <!-- Right Side Controls: Wraps cleanly inside mobile drawer, single-line on xl+ -->
                <div class="d-flex align-items-center gap-2 flex-wrap flex-xl-nowrap mt-3 mt-xl-0">
                    <!-- Helpline 1930 Pill -->
                    <a href="tel:1930" class="nav-helpline-pill text-nowrap" title="National Cyber Crime Reporting Helpline (Toll-Free 24x7)">
                        <i class="bi bi-telephone-fill text-warning"></i>
                        <span>Helpline <strong>1930</strong></span>
                    </a>

                    <?php if ($isAuth): ?>
                        <!-- USER IS LOGGED IN: Professional User Badge & Dropdown -->
                        <div class="dropdown ms-1">
                            <button class="nav-user-badge-btn dropdown-toggle" type="button" id="userMenuBtn" data-bs-toggle="dropdown" aria-expanded="false">
                                <span class="nav-user-avatar <?= $isAdmin ? 'admin-avatar' : '' ?>">
                                    <?= htmlspecialchars($user['avatar'] ?? 'U') ?>
                                </span>
                                <div class="nav-user-info d-none d-md-flex flex-column text-start">
                                    <span class="nav-user-name text-truncate"><?= htmlspecialchars($user['name'] ?? 'User') ?></span>
                                    <span class="nav-user-role"><?= htmlspecialchars($roleTitle) ?></span>
                                </div>
                            </button>
                            <ul class="dropdown-menu dropdown-menu-end shadow-sm border-0 py-2" aria-labelledby="userMenuBtn" style="min-width: 230px; border-radius: 10px;">
                                <li class="px-3 py-2 border-bottom mb-1">
                                    <div class="fw-bold text-dark small"><?= htmlspecialchars($user['name']) ?></div>
                                    <div class="text-secondary small font-monospace"><?= htmlspecialchars($user['email']) ?></div>
                                    <div class="mt-1">
                                        <span class="badge <?= $isAdmin ? 'bg-danger' : ($isOfficer ? 'bg-info text-dark' : 'bg-primary') ?> px-2 py-0" style="font-size: 0.7rem;">
                                            <?= htmlspecialchars($roleBadgeText) ?>
                                        </span>
                                    </div>
                                </li>
                                <li>
                                    <a class="dropdown-item py-2 small d-flex align-items-center justify-content-between" href="<?= htmlspecialchars($portalUrl) ?>">
                                        <span><i class="bi bi-speedometer2 text-primary me-2"></i><?= htmlspecialchars($portalLabel) ?></span>
                                        <?php if ($unreadNotifCount > 0): ?>
                                            <span class="badge bg-danger rounded-pill"><?= $unreadNotifCount ?></span>
                                        <?php endif; ?>
                                    </a>
                                </li>
                                <li>
                                    <a class="dropdown-item py-2 small d-flex align-items-center gap-2" href="analytics.php">
                                        <i class="bi bi-graph-up text-info"></i>Threat Analytics
                                    </a>
                                </li>
                                <li>
                                    <a class="dropdown-item py-2 small d-flex align-items-center gap-2" href="track.php">
                                        <i class="bi bi-search text-secondary"></i>Track Cases
                                    </a>
                                </li>
                                <?php if ($isAdmin): ?>
                                    <li><hr class="dropdown-divider my-1"></li>
                                    <li>
                                        <a class="dropdown-item py-2 small d-flex align-items-center gap-2 text-danger fw-semibold" href="admin-threat-intel.php">
                                            <i class="bi bi-shield-lock-fill"></i>Admin Threat Intel
                                        </a>
                                    </li>
                                    <li>
                                        <button class="dropdown-item py-2 small d-flex align-items-center gap-2 text-warning" onclick="App.simulateAttack(this)">
                                            <i class="bi bi-lightning-charge-fill"></i>Simulate Attack Test
                                        </button>
                                    </li>
                                <?php endif; ?>
                                <li><hr class="dropdown-divider my-1"></li>
                                <li>
                                    <a class="dropdown-item py-2 small d-flex align-items-center gap-2 text-danger fw-semibold" href="login.php?logout=1">
                                        <i class="bi bi-box-arrow-right"></i>Sign Out
                                    </a>
                                </li>
                            </ul>
                        </div>
                    <?php else: ?>
                        <!-- USER IS LOGGED OUT: Public Portal Sign In & Registration Controls Only -->
                        <a href="login.php" class="btn btn-sm btn-outline-light text-nowrap px-3 py-1 fw-semibold" style="font-size: 0.85rem; border-radius: 8px;">
                            <i class="bi bi-box-arrow-in-right me-1"></i>Sign In
                        </a>
                        <a href="login.php?mode=register" class="btn-fg-primary btn-sm text-nowrap px-3 py-1" style="font-size: 0.85rem;">
                            <i class="bi bi-person-plus me-1"></i>Register
                        </a>
                    <?php endif; ?>
                </div>
            </div>
        </div>
    </nav>
</header>
<main class="flex-grow-1">
