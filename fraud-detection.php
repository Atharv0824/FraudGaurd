<?php
/**
 * FraudGuard - Fraud Detection Centre Hub
 * Central access point for all automated and manual fraud detection modules.
 */
require_once __DIR__ . '/includes/engine/autoload.php';
include __DIR__ . '/includes/header.php';
include __DIR__ . '/includes/detection_nav.php';

$pdo = getDB();
$stats = $pdo->query("
    SELECT
        COUNT(*) as total_scans,
        SUM(CASE WHEN risk_level IN ('High', 'Critical') THEN 1 ELSE 0 END) as high_crit,
        SUM(CASE WHEN risk_level = 'Medium' THEN 1 ELSE 0 END) as suspicious,
        SUM(CASE WHEN linked_incident_ref IS NOT NULL THEN 1 ELSE 0 END) as reported_cases
    FROM detection_history
")->fetch();

$indStats = $pdo->query("
    SELECT
        COUNT(*) as total_indicators,
        SUM(CASE WHEN verification_status = 'verified' THEN 1 ELSE 0 END) as verified_indicators
    FROM fraud_indicators
")->fetch();
?>

<div class="container-fluid px-lg-4 py-4">
    <!-- Page Header -->
    <div class="fg-page-banner d-flex flex-wrap justify-content-between align-items-center gap-3">
        <div class="position-relative" style="z-index: 2;">
            <div class="d-flex align-items-center gap-2 mb-1">
                <span class="live-beacon"></span>
                <span class="small fw-bold text-uppercase" style="color: #6EE7B7; letter-spacing: 0.06em;">Central Fraud Risk Analysis Engine</span>
                <span class="badge bg-white bg-opacity-10 text-white border border-white border-opacity-25">Multi-Vector Inspection</span>
            </div>
            <h1 class="h3 fw-bold mb-1">Fraud Detection Centre</h1>
            <p class="small mb-0">
                Investigate suspicious emails, QR codes, website URLs, Indian phone numbers, UPI IDs, and payment screenshots before financial loss occurs.
            </p>
        </div>
        <div class="d-flex gap-2 flex-wrap position-relative" style="z-index: 2;">
            <a href="detection-history.php" class="btn btn-sm btn-outline-secondary">
                <i class="bi bi-clock-history me-1"></i>Detection History
            </a>
            <a href="index.php#report-section" class="btn-fg-primary btn-sm py-1 px-3">
                <i class="bi bi-file-earmark-plus me-1"></i>File Fraud Docket
            </a>
        </div>
    </div>

    <!-- Real Database Summary Tiles -->
    <div class="row g-3 mb-4">
        <div class="col-sm-6 col-xl-3">
            <div class="kpi-tile kpi-navy fg-tilt-card">
                <div>
                    <div class="kpi-label">Completed Investigations</div>
                    <div class="kpi-value fg-counter" data-target="<?= (int)($stats['total_scans'] ?? 0) ?>"><?= number_format((int)($stats['total_scans'] ?? 0)) ?></div>
                </div>
                <div class="kpi-foot"><i class="bi bi-cpu text-primary"></i>Stored in detection history</div>
            </div>
        </div>
        <div class="col-sm-6 col-xl-3">
            <div class="kpi-tile kpi-danger fg-tilt-card">
                <div>
                    <div class="kpi-label">High &amp; Critical Alerts</div>
                    <div class="kpi-value text-danger fg-counter" data-target="<?= (int)($stats['high_crit'] ?? 0) ?>"><?= number_format((int)($stats['high_crit'] ?? 0)) ?></div>
                </div>
                <div class="kpi-foot"><i class="bi bi-exclamation-octagon-fill text-danger"></i>Risk score &ge; 60/100</div>
            </div>
        </div>
        <div class="col-sm-6 col-xl-3">
            <div class="kpi-tile kpi-amber fg-tilt-card">
                <div>
                    <div class="kpi-label">Verified Threat Indicators</div>
                    <div class="kpi-value text-warning fg-counter" data-target="<?= (int)($indStats['verified_indicators'] ?? 0) ?>"><?= number_format((int)($indStats['verified_indicators'] ?? 0)) ?></div>
                </div>
                <div class="kpi-foot"><i class="bi bi-database-check text-warning"></i>Out of <?= (int)($indStats['total_indicators'] ?? 0) ?> tracked IOCs</div>
            </div>
        </div>
        <div class="col-sm-6 col-xl-3">
            <div class="kpi-tile kpi-green fg-tilt-card">
                <div>
                    <div class="kpi-label">Escalated to SOC Dockets</div>
                    <div class="kpi-value text-green fg-counter" data-target="<?= (int)($stats['reported_cases'] ?? 0) ?>"><?= number_format((int)($stats['reported_cases'] ?? 0)) ?></div>
                </div>
                <div class="kpi-foot"><i class="bi bi-shield-check text-success"></i>Converted to incident reports</div>
            </div>
        </div>
    </div>

    <!-- Detection Modules Grid -->
    <div class="row g-4 mb-4">
        <!-- Module 1 & 2: Gmail + Manual Email -->
        <div class="col-md-6 col-lg-4">
            <div class="scam-guide-card">
                <div class="d-flex justify-content-between align-items-start mb-2">
                    <div class="scam-guide-icon danger mb-0"><i class="bi bi-envelope-exclamation-fill"></i></div>
                    <span class="badge badge-status-investigating">OAuth 2.0 + EML</span>
                </div>
                <h5 class="fw-bold mt-3 mb-2" style="color: var(--fg-navy-primary);">Gmail &amp; Email Scam Detection</h5>
                <p class="text-secondary small flex-grow-1">
                    Connect Gmail securely via Google OAuth 2.0 (read-only), filter or select emails, configure Pub/Sub/polling monitoring, or upload raw <code>.eml</code> files to inspect SPF/DKIM/DMARC, attachments, and embedded links.
                </p>
                <a href="email-guard.php" class="btn-fg-primary btn-sm w-100 mt-2">
                    <i class="bi bi-arrow-right-circle me-1"></i>Open Email Guard
                </a>
            </div>
        </div>

        <!-- Module 3: QR Code -->
        <div class="col-md-6 col-lg-4">
            <div class="scam-guide-card">
                <div class="d-flex justify-content-between align-items-start mb-2">
                    <div class="scam-guide-icon info mb-0"><i class="bi bi-qr-code-scan"></i></div>
                    <span class="badge badge-status-neutral">Camera + Upload</span>
                </div>
                <h5 class="fw-bold mt-3 mb-2" style="color: var(--fg-navy-primary);">QR Code Fraud Detection</h5>
                <p class="text-secondary small flex-grow-1">
                    Decode QR images or scan via webcam before paying. Automatically extracts UPI payment URIs, website links, or hidden redirects and validates them without opening any destination.
                </p>
                <a href="qr-scanner.php" class="btn-fg-navy btn-sm w-100 mt-2">
                    <i class="bi bi-arrow-right-circle me-1"></i>Open QR Scanner
                </a>
            </div>
        </div>

        <!-- Module 4: URL Inspector -->
        <div class="col-md-6 col-lg-4">
            <div class="scam-guide-card">
                <div class="d-flex justify-content-between align-items-start mb-2">
                    <div class="scam-guide-icon warning mb-0"><i class="bi bi-link-45deg"></i></div>
                    <span class="badge badge-status-neutral">SSRF-Safe + VT/GSB</span>
                </div>
                <h5 class="fw-bold mt-3 mb-2" style="color: var(--fg-navy-primary);">Malicious URL &amp; Website Checker</h5>
                <p class="text-secondary small flex-grow-1">
                    Detect lookalike Indian bank domains, URL shorteners, raw IP links, unsafe ports, redirect chains (with SSRF protection), and optional VirusTotal / Google Safe Browsing reputation checks.
                </p>
                <a href="url-checker.php" class="btn-fg-navy btn-sm w-100 mt-2">
                    <i class="bi bi-arrow-right-circle me-1"></i>Open URL Inspector
                </a>
            </div>
        </div>

        <!-- Module 5 & 6: Phone & UPI -->
        <div class="col-md-6 col-lg-4">
            <div class="scam-guide-card">
                <div class="d-flex justify-content-between align-items-start mb-2">
                    <div class="scam-guide-icon danger mb-0"><i class="bi bi-telephone-x-fill"></i></div>
                    <span class="badge badge-status-new">+91 &amp; UPI VPA</span>
                </div>
                <h5 class="fw-bold mt-3 mb-2" style="color: var(--fg-navy-primary);">Phone Number &amp; UPI ID Checker</h5>
                <p class="text-secondary small flex-grow-1">
                    Normalize Indian (+91) &amp; international numbers and UPI VPAs, inspect verified vs pending community complaints in FraudGuard's threat database, and report suspicious identifiers.
                </p>
                <a href="phone-upi-checker.php" class="btn-fg-navy btn-sm w-100 mt-2">
                    <i class="bi bi-arrow-right-circle me-1"></i>Check Phone / UPI
                </a>
            </div>
        </div>

        <!-- Module 7: Image & Screenshot OCR -->
        <div class="col-md-6 col-lg-4">
            <div class="scam-guide-card">
                <div class="d-flex justify-content-between align-items-start mb-2">
                    <div class="scam-guide-icon green mb-0"><i class="bi bi-file-earmark-image"></i></div>
                    <span class="badge badge-status-resolved">OCR + EXIF</span>
                </div>
                <h5 class="fw-bold mt-3 mb-2" style="color: var(--fg-navy-primary);">Payment Screenshot &amp; Image Analyzer</h5>
                <p class="text-secondary small flex-grow-1">
                    Upload UPI/bank screenshots or scam ads for OCR extraction of UTR numbers, UPI IDs, and amounts, consistency checks, EXIF/software tampering detection, and indicator cross-referencing.
                </p>
                <a href="image-analyzer.php" class="btn-fg-navy btn-sm w-100 mt-2">
                    <i class="bi bi-arrow-right-circle me-1"></i>Analyze Screenshot
                </a>
            </div>
        </div>

        <!-- Module 9 & 10: History + Admin Threat Intel -->
        <div class="col-md-6 col-lg-4">
            <div class="scam-guide-card">
                <div class="d-flex justify-content-between align-items-start mb-2">
                    <div class="scam-guide-icon info mb-0"><i class="bi bi-clock-history"></i></div>
                    <span class="badge badge-status-neutral">Audit &amp; Escalation</span>
                </div>
                <h5 class="fw-bold mt-3 mb-2" style="color: var(--fg-navy-primary);">Detection History &amp; SOC Escalation</h5>
                <p class="text-secondary small flex-grow-1">
                    Review past investigation reports, filter by risk tier or module, and escalate any suspicious finding directly into the official incident reporting docket with 1 click.
                </p>
                <div class="d-flex gap-2 flex-wrap mt-2">
                    <a href="detection-history.php" class="btn-fg-outline btn-sm flex-grow-1">View History</a>
                    <?php if ($isAdmin): ?>
                        <a href="admin-threat-intel.php" class="btn-fg-danger btn-sm flex-grow-1">Admin Intel</a>
                    <?php endif; ?>
                </div>
            </div>
        </div>
    </div>

    <!-- Risk Scoring Methodology Transparency Card -->
    <div class="fg-card">
        <div class="fg-card-header d-flex justify-content-between align-items-center">
            <span class="fw-bold small" style="color: var(--fg-navy-primary);">
                <i class="bi bi-info-circle me-1 text-primary"></i>Central Risk Classification Thresholds
            </span>
            <span class="badge badge-status-neutral">Evidence-Based Scoring</span>
        </div>
        <div class="fg-card-body p-3">
            <div class="row g-2 text-center small">
                <div class="col-6 col-md-3">
                    <div class="p-2 rounded border" style="background-color: var(--fg-green-light); border-color: #B8DACB !important;">
                        <strong class="text-success">0 – 29: Low Risk</strong>
                        <div class="text-secondary" style="font-size: 0.78rem;">No high-risk signatures detected</div>
                    </div>
                </div>
                <div class="col-6 col-md-3">
                    <div class="p-2 rounded border" style="background-color: var(--fg-info-light); border-color: #C4D7E4 !important;">
                        <strong style="color: var(--fg-navy-secondary);">30 – 59: Medium Risk</strong>
                        <div class="text-secondary" style="font-size: 0.78rem;">Suspicious indicators — verify first</div>
                    </div>
                </div>
                <div class="col-6 col-md-3">
                    <div class="p-2 rounded border" style="background-color: var(--fg-warning-light); border-color: #F6D6A5 !important;">
                        <strong style="color: #8C5911;">60 – 79: High Risk</strong>
                        <div class="text-secondary" style="font-size: 0.78rem;">Strong fraud/phishing indicators</div>
                    </div>
                </div>
                <div class="col-6 col-md-3">
                    <div class="p-2 rounded border" style="background-color: var(--fg-danger-light); border-color: #F5B8B8 !important;">
                        <strong class="text-danger">80 – 100: Critical Risk</strong>
                        <div class="text-secondary" style="font-size: 0.78rem;">Confirmed threat / multiple high flags</div>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<?php include __DIR__ . '/includes/footer.php'; ?>
