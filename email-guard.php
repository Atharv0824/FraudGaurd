<?php
/**
 * FraudGuard - Modules 1 & 2: Automatic Gmail Scam Detection & Manual Email / .eml Scanner
 * Uses unified FraudGuard\Engine\EmailAnalyzer (shared across Gmail OAuth & manual/EML inspection).
 */
require_once __DIR__ . '/includes/engine/autoload.php';
include __DIR__ . '/includes/header.php';
include __DIR__ . '/includes/detection_nav.php';
?>

<div class="container-fluid px-lg-4 py-4">
    <!-- Top Command Bar -->
    <div class="fg-page-banner d-flex flex-wrap align-items-center justify-content-between gap-3">
        <div class="position-relative" style="z-index: 2;">
            <div class="d-flex align-items-center gap-2 mb-1">
                <span id="eg-beacon" class="live-beacon"></span>
                <span id="eg-status-text" class="small fw-bold text-uppercase" style="color: #6EE7B7; letter-spacing: 0.05em;">
                    Unified Email Fraud Engine Ready
                </span>
                <span class="badge bg-white bg-opacity-10 text-white border border-white border-opacity-25">Modules 1 &amp; 2</span>
            </div>
            <h1 class="h3 fw-bold mb-1">Gmail &amp; Email Scam Detection</h1>
            <p class="small mb-0">
                Connect Gmail via official Google OAuth 2.0 (read-only), filter or select emails to inspect, configure automated monitoring, or analyze pasted emails and <code>.eml</code> files.
            </p>
        </div>

        <div class="d-flex align-items-center gap-2 flex-wrap position-relative" style="z-index: 2;">
            <div class="form-check form-switch me-2">
                <input class="form-check-input" type="checkbox" id="eg-auto-report-toggle">
                <label class="form-check-label small fw-semibold text-white" for="eg-auto-report-toggle">Auto-Log High/Critical to SOC</label>
            </div>
            <button id="btn-toggle-monitor" type="button" class="btn btn-sm btn-outline-secondary" onclick="EmailGuard.toggleInboxMonitor()">
                <i class="bi bi-play-fill me-1"></i>Start Demo Feed
            </button>
            <button type="button" class="btn-fg-primary btn-sm py-1 px-3" onclick="EmailGuard.fetchIncomingEmail()">
                <i class="bi bi-envelope-exclamation me-1"></i>Test Simulated Mail
            </button>
        </div>
    </div>

    <!-- Live Fraud Interception Banner -->
    <div id="eg-live-fraud-banner" class="alert d-none mb-4 d-flex align-items-center justify-content-between flex-wrap gap-2"
         style="background-color: #FDF1F1; border: 1px solid #C74646; color: #991B1B;">
        <div class="d-flex align-items-center gap-2">
            <i class="bi bi-shield-fill-exclamation fs-4 text-danger"></i>
            <div id="eg-live-fraud-banner-text" class="small"></div>
        </div>
        <a href="dashboard.php" class="btn btn-sm btn-danger fw-semibold">Open SOC Console &rarr;</a>
    </div>

    <?php if (!empty($_GET['oauth_error'])): ?>
        <div class="alert alert-danger small mb-4">
            <i class="bi bi-exclamation-octagon-fill me-2"></i><?= e($_GET['oauth_error']) ?>
        </div>
    <?php elseif (($_GET['gmail'] ?? '') === 'connected'): ?>
        <div class="alert alert-success small mb-4">
            <i class="bi bi-check-circle-fill me-2"></i>Gmail connected via Google OAuth 2.0! Your OAuth tokens are encrypted server-side. Use the scan controls below to inspect your inbox.
        </div>
    <?php elseif (($_GET['gmail'] ?? '') === 'disconnected'): ?>
        <div class="alert alert-secondary small mb-4">
            <i class="bi bi-info-circle me-2"></i>Gmail disconnected and OAuth token revoked.
        </div>
    <?php endif; ?>

    <!-- Module 1: Simple Mailbox Integration (Zero API Keys Required) -->
    <div class="fg-card mb-4">
        <div class="fg-card-header d-flex flex-wrap justify-content-between align-items-center gap-2">
            <div class="d-flex align-items-center gap-2 flex-wrap">
                <span class="fw-bold" style="color: var(--fg-navy-primary);">
                    <i class="bi bi-envelope-check text-primary me-1"></i>Connect Your Mailbox (Read-Only Inbox Scanner)
                </span>
                <span id="eg-gmail-badge" class="badge bg-secondary">Not Connected</span>
            </div>
            <div class="d-flex align-items-center gap-2 flex-wrap">
                <button id="btn-open-imap" class="btn btn-sm btn-primary fw-semibold" type="button" data-bs-toggle="collapse" data-bs-target="#eg-imap-panel">
                    <i class="bi bi-mailbox me-1"></i>Connect Email / App Password
                </button>
                <a id="btn-connect-gmail" href="api/gmail_oauth.php?action=connect" class="btn btn-sm btn-danger fw-semibold d-none">
                    <i class="bi bi-google me-1"></i>Sign in with Google
                </a>
                <a id="btn-disconnect-gmail" href="api/gmail_oauth.php?action=disconnect" class="btn btn-sm btn-outline-secondary d-none">
                    Disconnect Mailbox
                </a>
            </div>
        </div>

        <!-- Permission Transparency Notice -->
        <div class="px-4 py-2 border-bottom small text-secondary" style="background-color: #FAFCFD;">
            <i class="bi bi-shield-lock text-success me-1"></i>
            <strong>Zero API Setup Required:</strong> Connect any Gmail, Outlook, or Yahoo inbox directly with an <strong>App Password</strong> (no Google Cloud keys needed), or test immediately using <strong>Test Simulated Mail</strong> / <strong>Manual Email &amp; <code>.eml</code> Scanner</strong> below. FraudGuard reads emails read-only and never sends or deletes mail.
        </div>

        <!-- Clean User-Friendly IMAP Connect Panel -->
        <div class="collapse show" id="eg-imap-panel">
            <div class="fg-card-body p-4" style="background-color: #FAFCFD;">
                <form id="eg-imap-form" class="row g-3 align-items-end" autocomplete="off" onsubmit="EmailGuard.connectMailbox(event)">
                    <div class="col-md-4">
                        <label class="form-label small fw-semibold">Your Email Address</label>
                        <input type="email" id="imap-email" class="form-control form-control-fg" required placeholder="you@gmail.com">
                    </div>
                    <div class="col-md-4">
                        <label class="form-label small fw-semibold d-flex justify-content-between align-items-center flex-wrap gap-1">
                            <span>Google App Password <span id="imap-letter-counter" class="text-muted fw-normal">(16 letters)</span></span>
                            <a href="https://myaccount.google.com/apppasswords" target="_blank" rel="noopener noreferrer" class="text-primary fw-semibold" style="font-size:0.75rem;">
                                <i class="bi bi-box-arrow-up-right me-1"></i>Get App Password
                            </a>
                        </label>
                        <div class="input-group">
                            <input type="password" id="imap-app-pass" class="form-control form-control-fg font-monospace" required autocomplete="new-password" placeholder="xxxx xxxx xxxx xxxx (16 letters)" oninput="EmailGuard.updateAppPassCounter()">
                            <button type="button" class="btn btn-outline-secondary" onclick="EmailGuard.toggleAppPassVisibility(this)" title="Show / Hide App Password" aria-label="Show or hide App Password">
                                <i class="bi bi-eye"></i>
                            </button>
                        </div>
                    </div>
                    <div class="col-md-2">
                        <label class="form-label small fw-semibold">Mail Server <span class="text-muted fw-normal">(Optional)</span></label>
                        <input type="text" id="imap-host" class="form-control form-control-fg font-monospace" placeholder="Leave blank (auto)">
                    </div>
                    <div class="col-md-2 d-grid">
                        <button type="submit" id="btn-imap-submit" class="btn-fg-primary btn-sm py-2">
                            <i class="bi bi-plug me-1"></i>Connect &amp; Sync
                        </button>
                    </div>
                    <div class="col-12 d-flex flex-wrap justify-content-between align-items-center gap-2">
                        <div id="eg-imap-msg" class="small text-secondary">
                            <strong>Important:</strong> Google blocks normal Gmail passwords here. Enable <em>2-Step Verification</em> on Google Account -> open
                            <a href="https://myaccount.google.com/apppasswords" target="_blank" rel="noopener noreferrer" class="fw-semibold">myaccount.google.com/apppasswords</a>
                            -> generate 16-letter key -> paste above.
                        </div>
                        <button type="button" class="btn btn-sm btn-outline-secondary text-nowrap" onclick="EmailGuard.fetchIncomingEmail()">
                            <i class="bi bi-lightning-charge me-1 text-warning"></i>Try Demo Mail Without Login
                        </button>
                    </div>
                </form>
            </div>
        </div>

        <!-- Connected Gmail Controls: Filters, Selective Scan & Automatic Monitoring -->
        <div id="eg-gmail-controls" class="fg-card-body p-4 d-none">
            <div class="row g-3 mb-3 align-items-end">
                <div class="col-md-2">
                    <label class="form-label small fw-semibold">Date From</label>
                    <input type="date" id="gm-date-from" class="form-control form-control-fg form-control-sm">
                </div>
                <div class="col-md-2">
                    <label class="form-label small fw-semibold">Date To</label>
                    <input type="date" id="gm-date-to" class="form-control form-control-fg form-control-sm">
                </div>
                <div class="col-md-3">
                    <label class="form-label small fw-semibold">Filter by Sender</label>
                    <input type="text" id="gm-sender" class="form-control form-control-fg form-control-sm" placeholder="e.g. alerts@bank.com">
                </div>
                <div class="col-md-2">
                    <label class="form-label small fw-semibold">Batch Limit (Max 15)</label>
                    <select id="gm-limit" class="form-select form-select-fg form-select-sm">
                        <option value="5">Latest 5</option>
                        <option value="8" selected>Latest 8</option>
                        <option value="12">Latest 12</option>
                        <option value="15">Latest 15</option>
                    </select>
                </div>
                <div class="col-md-3">
                    <div class="form-check mb-2">
                        <input class="form-check-input" type="checkbox" id="gm-unread">
                        <label class="form-check-label small fw-semibold" for="gm-unread">Unread Emails Only</label>
                    </div>
                </div>
            </div>

            <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
                <div class="d-flex flex-wrap gap-2">
                    <button type="button" id="btn-list-gmail" class="btn btn-sm btn-outline-primary" onclick="EmailGuard.listGmailMessages()">
                        <i class="bi bi-list-check me-1"></i>List Emails to Select
                    </button>
                    <button type="button" id="btn-scan-gmail-now" class="btn-fg-primary btn-sm" onclick="EmailGuard.scanConnectedGmail()">
                        <i class="bi bi-shield-check me-1"></i>Scan Filtered Inbox
                    </button>
                    <button type="button" id="btn-scan-selected-gmail" class="btn btn-sm btn-danger d-none" onclick="EmailGuard.scanSelectedGmail()">
                        <i class="bi bi-check2-square me-1"></i>Scan Selected (<span id="gm-selected-count">0</span>)
                    </button>
                    <button type="button" id="btn-next-gmail-page" class="btn btn-sm btn-outline-secondary d-none" onclick="EmailGuard.loadNextGmailPage()">
                        Next Page &rarr;
                    </button>
                </div>

                <!-- Automatic Sync Controls -->
                <div class="d-flex flex-wrap gap-2 align-items-center">
                    <button type="button" class="btn btn-sm btn-outline-success" onclick="EmailGuard.enablePolling()">
                        <i class="bi bi-arrow-repeat me-1"></i>Enable Auto Sync
                    </button>
                    <button type="button" class="btn btn-sm btn-outline-secondary" onclick="EmailGuard.stopWatch()">
                        Stop Auto
                    </button>
                </div>
            </div>

            <!-- Selectable Email List -->
            <div id="gm-message-picker" class="d-none border rounded p-3 mb-2" style="background-color: #FAFCFD; max-height: 260px; overflow-y: auto;"></div>
            <div id="gm-scan-progress" class="d-none small text-primary fw-semibold mb-2">
                <span class="spinner-border spinner-border-sm me-1"></span><span id="gm-progress-text">Fetching and analyzing emails...</span>
            </div>
        </div>
    </div>

    <!-- Email Guard Metrics -->
    <div class="row g-3 mb-4">
        <div class="col-sm-6 col-xl-3">
            <div class="kpi-tile kpi-navy">
                <div>
                    <div class="kpi-label">Emails Analyzed</div>
                    <div class="kpi-value" id="eg-kpi-scanned">0</div>
                </div>
                <div class="kpi-foot"><i class="bi bi-envelope-check text-primary"></i>Header, auth &amp; URL inspection</div>
            </div>
        </div>
        <div class="col-sm-6 col-xl-3">
            <div class="kpi-tile kpi-danger">
                <div>
                    <div class="kpi-label">High / Critical Risk</div>
                    <div class="kpi-value text-danger" id="eg-kpi-fraud">0</div>
                </div>
                <div class="kpi-foot"><i class="bi bi-exclamation-octagon-fill text-danger"></i>Likely phishing or fraud</div>
            </div>
        </div>
        <div class="col-sm-6 col-xl-3">
            <div class="kpi-tile kpi-amber">
                <div>
                    <div class="kpi-label">Suspicious Warnings</div>
                    <div class="kpi-value text-warning" id="eg-kpi-suspicious">0</div>
                </div>
                <div class="kpi-foot"><i class="bi bi-exclamation-triangle-fill text-warning"></i>Needs manual verification</div>
            </div>
        </div>
        <div class="col-sm-6 col-xl-3">
            <div class="kpi-tile kpi-green">
                <div>
                    <div class="kpi-label">Low Risk According to Checks</div>
                    <div class="kpi-value text-green" id="eg-kpi-safe">0</div>
                </div>
                <div class="kpi-foot"><i class="bi bi-shield-check text-success"></i>No scam signatures triggered</div>
            </div>
        </div>
    </div>

    <div class="row g-4">
        <!-- Left Column: Scanned Emails & Investigation Feed with Filters -->
        <div class="col-lg-6">
            <div class="fg-card h-100">
                <div class="fg-card-header d-flex flex-wrap justify-content-between align-items-center gap-2">
                    <span class="fw-bold" style="color: var(--fg-navy-primary);">
                        <i class="bi bi-inbox-fill text-primary me-2"></i>Scanned Emails &amp; Live Feed
                    </span>
                    <div class="btn-group btn-group-sm" role="group" aria-label="Filter email results">
                        <button type="button" class="btn btn-outline-secondary active" onclick="EmailGuard.setFeedFilter('all', this)">All</button>
                        <button type="button" class="btn btn-outline-success" onclick="EmailGuard.setFeedFilter('Low', this)">Safe</button>
                        <button type="button" class="btn btn-outline-warning" onclick="EmailGuard.setFeedFilter('Medium', this)">Suspicious</button>
                        <button type="button" class="btn btn-outline-danger" onclick="EmailGuard.setFeedFilter('High', this)">High</button>
                        <button type="button" class="btn btn-outline-danger" onclick="EmailGuard.setFeedFilter('Critical', this)">Critical</button>
                    </div>
                </div>
                <div class="fg-card-body p-3" id="inbox-auto-feed" style="max-height: 700px; overflow-y: auto;">
                    <div id="inbox-empty-state" class="text-center text-secondary py-5">
                        Connect Gmail to scan your inbox, or click <strong>Test Simulated Mail</strong> / <strong>Start Demo Feed</strong> above.
                    </div>
                </div>
            </div>
        </div>

        <!-- Right Column: Module 2 - Manual Email & .eml Investigation -->
        <div class="col-lg-6">
            <div class="fg-card mb-4">
                <div class="fg-card-header d-flex justify-content-between align-items-center">
                    <span class="fw-bold" style="color: var(--fg-navy-primary);">
                        <i class="bi bi-envelope-open-fill text-danger me-2"></i>Manual Email &amp; <code>.eml</code> Investigation
                    </span>
                    <span class="badge badge-status-neutral small">Shared Engine</span>
                </div>
                <div class="fg-card-body p-4">
                    <div class="row g-3 mb-3">
                        <div class="col-md-6">
                            <label class="form-label small fw-semibold">Sender Email Address</label>
                            <input type="text" id="eg-sender-email" class="form-control form-control-fg"
                                   placeholder="e.g. sbi.kyc.alert@gmail.com">
                        </div>
                        <div class="col-md-6">
                            <label class="form-label small fw-semibold">Email Subject</label>
                            <input type="text" id="eg-subject" class="form-control form-control-fg"
                                   placeholder="e.g. URGENT: Account Blocked Tonight">
                        </div>
                    </div>

                    <div class="mb-3">
                        <label class="form-label small fw-semibold">Email Body Content</label>
                        <textarea id="eg-body" class="form-control form-control-fg" rows="4"
                                  placeholder="Paste email body text here to analyze phishing patterns, credential requests, and embedded links..."></textarea>
                    </div>

                    <!-- Drop .eml or paste raw MIME headers -->
                    <div id="eg-drop-zone" class="p-3 rounded border mb-3 text-center" style="border-style: dashed !important; background-color: #FAFCFD;">
                        <i class="bi bi-file-earmark-arrow-up fs-4 text-primary"></i>
                        <div class="small fw-semibold mt-1">Drop a <code>.eml</code> file here or choose file to safely parse MIME, SPF/DKIM/DMARC &amp; attachment metadata</div>
                        <input type="file" id="eg-eml-file" accept=".eml,.txt" class="form-control form-control-sm mt-2 mx-auto" style="max-width: 300px;">
                    </div>

                    <div class="mb-3">
                        <label class="form-label small fw-semibold">Or Paste Raw Email Source / Headers (Optional)</label>
                        <textarea id="eg-raw-eml" class="form-control form-control-fg font-monospace" rows="3"
                                  placeholder="From: SBI Desk <alert@sbi-kyc.xyz>&#10;Reply-To: hacker@gmail.com&#10;Authentication-Results: spf=fail dkim=fail&#10;Subject: KYC Expired..."></textarea>
                    </div>

                    <div class="d-flex flex-wrap justify-content-between align-items-center gap-2">
                        <div class="d-flex gap-2 flex-wrap">
                            <button type="button" class="btn btn-sm btn-light border" onclick="EmailGuard.fetchIncomingEmail(0)">Sample: Fake SBI KYC</button>
                            <button type="button" class="btn btn-sm btn-light border" onclick="EmailGuard.fetchIncomingEmail(2)">Sample: Digital Arrest</button>
                            <button type="button" class="btn btn-sm btn-light border" onclick="EmailGuard.fetchIncomingEmail(1)">Sample: Safe Bank Mail</button>
                        </div>
                        <button type="button" class="btn-fg-primary" onclick="EmailGuard.runManualScan()">
                            <i class="bi bi-shield-check me-1"></i>Scan Email Now
                        </button>
                    </div>

                    <div id="eg-manual-result" class="verifier-result-box mt-3"></div>
                </div>
            </div>

            <!-- Mailbox Tips & Authentication Notes -->
            <div class="fg-card">
                <div class="fg-card-header">
                    <span class="fw-bold small" style="color: var(--fg-navy-primary);">
                        <i class="bi bi-info-circle me-1 text-primary"></i>How Email Fraud Detection Works
                    </span>
                </div>
                <div class="fg-card-body p-3 small text-secondary">
                    <ul class="mb-0 ps-3">
                        <li><strong>Zero-API Mailbox Sync:</strong> Connect Gmail, Outlook, or Yahoo using an <strong>App Password</strong> via encrypted IMAP/SSL — no Google Cloud project or API keys required.</li>
                        <li><strong>Instant Offline Analysis:</strong> Upload any saved <code>.eml</code> file or paste email headers/body above to inspect SPF/DKIM/DMARC, Reply-To spoofing, phishing links, UPI IDs, and dangerous attachments locally.</li>
                        <li><strong>SPF/DKIM Caveat:</strong> Passing SPF/DKIM alone never guarantees safety — FraudGuard never marks unknown external senders safe without verification.</li>
                    </ul>
                </div>
            </div>
        </div>
    </div>
</div>

<!-- Email Investigation Detail Modal -->
<div class="modal fade" id="modal-email-report" tabindex="-1" aria-hidden="true">
    <div class="modal-dialog modal-lg modal-dialog-scrollable">
        <div class="modal-content modal-content-fg">
            <div class="modal-header modal-header-fg">
                <div>
                    <span id="em-modal-risk" class="me-2"></span>
                    <span id="em-modal-ref" class="badge badge-status-neutral font-monospace"></span>
                    <h5 class="modal-title fw-bold mt-1 mb-0" style="color: var(--fg-navy-primary);" id="em-modal-subject"></h5>
                </div>
                <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
            </div>
            <div class="modal-body p-4" id="em-modal-body"></div>
            <div class="modal-footer modal-footer-fg justify-content-between">
                <a id="em-modal-report-btn" href="#" class="btn btn-sm btn-danger fw-semibold">
                    <i class="bi bi-flag-fill me-1"></i>REPORT THIS SUSPICIOUS ACTIVITY
                </a>
                <button type="button" class="btn btn-sm btn-outline-secondary" data-bs-dismiss="modal">Close</button>
            </div>
        </div>
    </div>
</div>

<script src="assets/js/email-guard.js"></script>
<?php include __DIR__ . '/includes/footer.php'; ?>
