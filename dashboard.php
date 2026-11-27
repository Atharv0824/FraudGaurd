<?php
/**
 * FraudGuard - SOC Real-Time Digital Fraud Incident Monitoring Center
 * Clean Solid-Color Cybersecurity Product Architecture
 */
require_once __DIR__ . '/config/database.php';
require_once __DIR__ . '/config/constants.php';
require_once __DIR__ . '/auth/auth.php';
require_once __DIR__ . '/includes/security.php';

// Strict Admin-only access enforced server-side
$user = requireRole(['admin'], 'admin-login.php');
include __DIR__ . '/includes/header.php';
?>

<div class="container-fluid px-lg-4 py-3">
    <!-- Dashboard Command Bar -->
    <div class="fg-page-banner d-flex flex-wrap align-items-center justify-content-between gap-3">
        <div class="position-relative" style="z-index: 2;">
            <div class="d-flex align-items-center gap-2 mb-1 flex-wrap">
                <span id="stream-beacon" class="live-beacon"></span>
                <span id="stream-status-text" class="fw-bold small text-uppercase" style="color: #6EE7B7; letter-spacing: 0.05em;">Live Feed Active (3s Polling)</span>
                <span class="badge bg-white bg-opacity-10 text-white border border-white border-opacity-25 ms-1">SOC Triage Center</span>
                <span class="badge bg-info bg-opacity-25 text-info border border-info border-opacity-25 small">Indian Financial Grid</span>
            </div>
            <h2 class="h3 fw-bold mb-0">Admin Control Center &amp; Officer Assignment Console</h2>
            <div class="small mt-1" style="color: #B4C6D4;">
                <i class="bi bi-shield-check me-1 text-info"></i>Centralized Citizen Management, Officer Assignment &amp; Live Incident Triage
            </div>
        </div>

        <div class="d-flex align-items-center gap-2 flex-wrap position-relative" style="z-index: 2;">
            <!-- Audio Alarm Toggle -->
            <button id="toggle-audio-btn" type="button" class="btn btn-sm btn-outline-secondary">
                <i class="bi bi-volume-up-fill me-1"></i>Alarm On
            </button>

            <!-- Stream Pause/Resume -->
            <button id="toggle-stream-btn" type="button" class="btn btn-sm btn-outline-success text-white">
                <i class="bi bi-pause-fill me-1"></i>Pause Stream
            </button>

            <!-- Export CSV -->
            <button id="btn-export-csv" type="button" class="btn btn-sm btn-outline-secondary">
                <i class="bi bi-file-earmark-spreadsheet me-1"></i>Export CSV
            </button>

            <!-- Live Simulation Button -->
            <button type="button" class="btn-fg-primary btn-sm py-1 px-3" onclick="App.simulateAttack(this)" title="Injects a realistic attack to demonstrate live alert stream and synthesized audio">
                <i class="bi bi-lightning-charge-fill text-warning me-1"></i>Simulate Live Fraud
            </button>
        </div>
    </div>

    <!-- Executive KPI Metric Cards -->
    <div class="row g-3 mb-4">
        <div class="col-sm-6 col-xl-3">
            <div class="kpi-tile kpi-navy">
                <div>
                    <div class="kpi-label">Total Ingested Incidents</div>
                    <div class="kpi-value" id="kpi-total">&mdash;</div>
                </div>
                <div class="kpi-foot">
                    <i class="bi bi-shield-check text-primary"></i>All-time logged cases
                </div>
            </div>
        </div>

        <div class="col-sm-6 col-xl-3">
            <div class="kpi-tile kpi-amber">
                <div>
                    <div class="kpi-label">Active / Under Triage</div>
                    <div class="kpi-value text-warning" id="kpi-active">&mdash;</div>
                </div>
                <div class="kpi-foot">
                    <i class="bi bi-clock-history text-warning"></i>Requires investigator action
                </div>
            </div>
        </div>

        <div class="col-sm-6 col-xl-3">
            <div class="kpi-tile kpi-danger">
                <div>
                    <div class="kpi-label">Critical Threat Alerts</div>
                    <div class="kpi-value text-danger" id="kpi-critical">&mdash;</div>
                </div>
                <div class="kpi-foot">
                    <i class="bi bi-exclamation-triangle-fill text-danger"></i>High-loss or active threat
                </div>
            </div>
        </div>

        <div class="col-sm-6 col-xl-3">
            <div class="kpi-tile kpi-green">
                <div>
                    <div class="kpi-label">Total Financial Exposure</div>
                    <div class="kpi-value text-green" id="kpi-loss">&mdash;</div>
                </div>
                <div class="kpi-foot">
                    <i class="bi bi-currency-rupee text-success"></i>Cumulative at-risk (INR)
                </div>
            </div>
        </div>
    </div>

    <!-- Analytics Charts Row -->
    <div class="row g-3 mb-4">
        <div class="col-lg-8">
            <div class="fg-card h-100">
                <div class="fg-card-header d-flex justify-content-between align-items-center">
                    <span class="fw-bold" style="color: var(--fg-navy-primary);">
                        <i class="bi bi-graph-up text-primary me-2"></i>7-Day Ingestion Velocity & Anomaly Trends
                    </span>
                    <span class="badge badge-status-neutral small">Real-Time Aggregates</span>
                </div>
                <div class="fg-card-body p-3">
                    <div style="height: 220px;">
                        <canvas id="chart-trend"></canvas>
                    </div>
                </div>
            </div>
        </div>

        <div class="col-lg-4">
            <div class="fg-card h-100">
                <div class="fg-card-header d-flex justify-content-between align-items-center">
                    <span class="fw-bold" style="color: var(--fg-navy-primary);">
                        <i class="bi bi-pie-chart text-primary me-2"></i>Threat Vector Distribution
                    </span>
                    <span class="badge badge-status-neutral small">Category Split</span>
                </div>
                <div class="fg-card-body p-3">
                    <div style="height: 220px;">
                        <canvas id="chart-category"></canvas>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <!-- Live Incidents Monitoring Table Card -->
    <div class="fg-card mb-4">
        <div class="fg-card-header">
            <div class="row g-2 align-items-center">
                <div class="col-md-3">
                    <div class="input-group input-group-sm">
                        <span class="input-group-text bg-white border"><i class="bi bi-search text-secondary"></i></span>
                        <input type="text" id="filter-search" class="form-control form-control-fg form-control-sm" placeholder="Search Ref, Suspect, IP, Title...">
                    </div>
                </div>
                <div class="col-sm-6 col-md-3">
                    <select id="filter-category" class="form-select form-select-fg form-select-sm">
                        <option value="all">All Threat Categories</option>
                        <?php foreach (FRAUD_CATEGORIES as $k => $c): ?>
                            <option value="<?= $k ?>"><?= $c['label'] ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="col-sm-3 col-md-2">
                    <select id="filter-severity" class="form-select form-select-fg form-select-sm">
                        <option value="all">All Severities</option>
                        <?php foreach (SEVERITY_LEVELS as $lvl => $m): ?>
                            <option value="<?= $lvl ?>"><?= $lvl ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="col-sm-3 col-md-2">
                    <select id="filter-status" class="form-select form-select-fg form-select-sm">
                        <option value="all">All Statuses</option>
                        <?php foreach (INCIDENT_STATUSES as $st => $m): ?>
                            <option value="<?= $st ?>"><?= $st ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="col-md-2 text-md-end">
                    <span class="badge badge-status-resolved py-2 px-3 small">
                        <span class="live-beacon me-1"></span>Auto-Streaming
                    </span>
                </div>
            </div>
        </div>

        <div class="table-responsive">
            <table class="table-fg" id="incidents-table">
                <thead>
                    <tr>
                        <th style="width: 140px;">Reference ID</th>
                        <th>Incident Headline & Category</th>
                        <th style="width: 110px;">Severity</th>
                        <th style="width: 110px;">Risk Score</th>
                        <th style="width: 130px;" class="text-end">Loss Exposure</th>
                        <th style="width: 150px;">Status</th>
                        <th style="width: 170px;">Assigned Agent</th>
                        <th style="width: 100px;" class="text-end">Actions</th>
                    </tr>
                </thead>
                <tbody id="incidents-table-body">
                    <tr>
                        <td colspan="8" class="text-center py-5 text-secondary">
                            <span class="spinner-border spinner-border-sm me-2 text-primary"></span>Loading real-time incidents feed...
                        </td>
                    </tr>
                </tbody>
            </table>
        </div>
    </div>

    <!-- Simplified Admin Operations & Citizen-Officer Assignment Console -->
    <div id="admin-workflow-section" class="mt-4 pt-4 border-top" style="border-color: var(--fg-border) !important;">
        <input type="hidden" id="admin-wf-csrf" value="<?= htmlspecialchars(fg_csrf_token()) ?>">

        <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
            <div>
                <span class="badge bg-primary-subtle text-primary border border-primary-subtle mb-1">ADMIN OPERATIONS</span>
                <h3 class="h4 fw-bold mb-0" style="color: var(--fg-navy-primary);">Citizen, Officer &amp; Request Assignment Desk</h3>
            </div>
            <div class="d-flex flex-wrap gap-2">
                <a href="admin-threat-intel.php" class="btn btn-sm btn-outline-danger fw-semibold"><i class="bi bi-shield-lock me-1"></i>Threat Intelligence Console</a>
                <a href="analytics.php" class="btn btn-sm btn-outline-secondary fw-semibold"><i class="bi bi-graph-up me-1"></i>Analytics</a>
                <a href="fraud-detection.php" class="btn btn-sm btn-outline-secondary fw-semibold"><i class="bi bi-cpu me-1"></i>Detection Centre</a>
                <button type="button" class="btn btn-sm btn-outline-primary" onclick="dashboard.refreshWorkflowData()"><i class="bi bi-arrow-clockwise me-1"></i>Refresh Workspace</button>
            </div>
        </div>

        <!-- 9 Clear Management Metrics -->
        <div class="row g-2 mb-4" id="admin-wf-metrics">
            <div class="col-6 col-md-4 col-xl"><div class="kpi-tile kpi-navy py-2 px-3"><div class="kpi-label">Citizens</div><div class="kpi-value fs-4" id="wf-kpi-citizens">&mdash;</div></div></div>
            <div class="col-6 col-md-4 col-xl"><div class="kpi-tile kpi-navy py-2 px-3"><div class="kpi-label">Officers</div><div class="kpi-value fs-4" id="wf-kpi-officers">&mdash;</div></div></div>
            <div class="col-6 col-md-4 col-xl"><div class="kpi-tile kpi-amber py-2 px-3"><div class="kpi-label">New</div><div class="kpi-value fs-4 text-primary" id="wf-kpi-new">&mdash;</div></div></div>
            <div class="col-6 col-md-4 col-xl"><div class="kpi-tile kpi-danger py-2 px-3"><div class="kpi-label">Unassigned</div><div class="kpi-value fs-4 text-danger" id="wf-kpi-unassigned">&mdash;</div></div></div>
            <div class="col-6 col-md-4 col-xl"><div class="kpi-tile kpi-navy py-2 px-3"><div class="kpi-label">Assigned</div><div class="kpi-value fs-4" id="wf-kpi-assigned">&mdash;</div></div></div>
            <div class="col-6 col-md-4 col-xl"><div class="kpi-tile kpi-amber py-2 px-3"><div class="kpi-label">In Progress</div><div class="kpi-value fs-4 text-warning" id="wf-kpi-inprogress">&mdash;</div></div></div>
            <div class="col-6 col-md-4 col-xl"><div class="kpi-tile kpi-amber py-2 px-3"><div class="kpi-label">Pending</div><div class="kpi-value fs-4 text-warning" id="wf-kpi-pending">&mdash;</div></div></div>
            <div class="col-6 col-md-4 col-xl"><div class="kpi-tile kpi-green py-2 px-3"><div class="kpi-label">Completed</div><div class="kpi-value fs-4 text-success" id="wf-kpi-completed">&mdash;</div></div></div>
            <div class="col-6 col-md-4 col-xl"><div class="kpi-tile kpi-danger py-2 px-3"><div class="kpi-label">Overdue SLA</div><div class="kpi-value fs-4 text-danger" id="wf-kpi-overdue">&mdash;</div></div></div>
        </div>

        <!-- Clean Tabbed Workspace -->
        <ul class="nav nav-pills mb-3 gap-2" id="admin-wf-tabs" role="tablist">
            <li class="nav-item" role="presentation">
                <button class="nav-link active fw-semibold" id="tab-wf-requests" data-bs-toggle="pill" data-bs-target="#pane-wf-requests" type="button" role="tab">
                    <i class="bi bi-person-check-fill me-1"></i>Requests &amp; Assignment
                </button>
            </li>
            <li class="nav-item" role="presentation">
                <button class="nav-link fw-semibold" id="tab-wf-officers" data-bs-toggle="pill" data-bs-target="#pane-wf-officers" type="button" role="tab">
                    <i class="bi bi-person-badge me-1"></i>Officers &amp; Workloads
                </button>
            </li>
            <li class="nav-item" role="presentation">
                <button class="nav-link fw-semibold" id="tab-wf-citizens" data-bs-toggle="pill" data-bs-target="#pane-wf-citizens" type="button" role="tab">
                    <i class="bi bi-people me-1"></i>Registered Citizens
                </button>
            </li>
            <li class="nav-item" role="presentation">
                <button class="nav-link fw-semibold" id="tab-wf-activity" data-bs-toggle="pill" data-bs-target="#pane-wf-activity" type="button" role="tab">
                    <i class="bi bi-bell me-1"></i>Notifications, Audit &amp; Logs <span class="badge bg-danger ms-1 d-none" id="wf-notif-badge">0</span>
                </button>
            </li>
            <li class="nav-item" role="presentation">
                <button class="nav-link fw-semibold" id="tab-wf-settings" data-bs-toggle="pill" data-bs-target="#pane-wf-settings" type="button" role="tab">
                    <i class="bi bi-sliders me-1"></i>System Settings
                </button>
            </li>
        </ul>

        <div class="tab-content">
            <!-- Tab 1: Requests & Officer Assignment -->
            <div class="tab-pane fade show active" id="pane-wf-requests" role="tabpanel">
                <div class="fg-card">
                    <div class="fg-card-header d-flex flex-wrap align-items-center justify-content-between gap-2">
                        <span class="fw-bold"><i class="bi bi-inbox text-primary me-2"></i>Citizen Service / Fraud Requests Queue</span>
                        <div class="d-flex flex-wrap gap-2">
                            <input type="text" id="wf-req-search" class="form-control form-control-fg form-control-sm" style="width:180px;" placeholder="Search Ref ID, title...">
                            <input type="text" id="wf-req-location" class="form-control form-control-fg form-control-sm" style="width:140px;" placeholder="Location...">
                            <select id="wf-req-category" class="form-select form-select-fg form-select-sm" style="width:155px;">
                                <option value="all">All Categories</option>
                                <?php foreach (FRAUD_CATEGORIES as $key => $meta): ?>
                                    <option value="<?= htmlspecialchars($key) ?>"><?= htmlspecialchars($meta['label']) ?></option>
                                <?php endforeach; ?>
                            </select>
                            <select id="wf-req-assignment" class="form-select form-select-fg form-select-sm" style="width:145px;">
                                <option value="all">All Assignments</option>
                                <option value="unassigned">Unassigned Only</option>
                                <option value="assigned">Assigned Active</option>
                                <option value="overdue">Overdue SLA</option>
                            </select>
                            <select id="wf-req-status" class="form-select form-select-fg form-select-sm" style="width:145px;">
                                <option value="all">All Statuses</option>
                                <?php foreach (INCIDENT_STATUSES as $st => $m): ?>
                                    <option value="<?= htmlspecialchars($st) ?>"><?= htmlspecialchars($st) ?></option>
                                <?php endforeach; ?>
                            </select>
                        </div>
                    </div>
                    <div class="table-responsive">
                        <table class="table-fg mb-0 align-middle">
                            <thead>
                                <tr>
                                    <th>Request ID</th>
                                    <th>Request Title &amp; Category</th>
                                    <th>Location</th>
                                    <th>Citizen / Reporter</th>
                                    <th>Status &amp; SLA</th>
                                    <th>Assigned Officer</th>
                                    <th class="text-end">Action</th>
                                </tr>
                            </thead>
                            <tbody id="wf-requests-tbody">
                                <tr><td colspan="7" class="text-center py-4 text-secondary">Loading citizen requests...</td></tr>
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>

            <!-- Tab 2: Officers & Workloads -->
            <div class="tab-pane fade" id="pane-wf-officers" role="tabpanel">
                <div class="fg-card">
                    <div class="fg-card-header d-flex flex-wrap justify-content-between align-items-center gap-2">
                        <span class="fw-bold"><i class="bi bi-person-badge text-primary me-2"></i>Registered Officers &amp; Active Case Load</span>
                        <div class="d-flex flex-wrap gap-2">
                            <input type="text" id="wf-officer-search" class="form-control form-control-fg form-control-sm" style="width:220px;" placeholder="Search name, code, area...">
                            <button type="button" class="btn btn-sm btn-primary" data-bs-toggle="modal" data-bs-target="#modal-create-officer">
                                <i class="bi bi-person-plus-fill me-1"></i>Add Investigator
                            </button>
                        </div>
                    </div>
                    <div class="table-responsive">
                        <table class="table-fg mb-0 align-middle">
                            <thead>
                                <tr>
                                    <th>Officer Code</th>
                                    <th>Officer Name &amp; Contact</th>
                                    <th>Department &amp; Role</th>
                                    <th>Service Area</th>
                                    <th class="text-center">Active Workload</th>
                                    <th>Duty Availability</th>
                                </tr>
                            </thead>
                            <tbody id="wf-officers-tbody">
                                <tr><td colspan="6" class="text-center py-4 text-secondary">Loading officers...</td></tr>
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>

            <!-- Tab 3: Registered Citizens -->
            <div class="tab-pane fade" id="pane-wf-citizens" role="tabpanel">
                <div class="fg-card">
                    <div class="fg-card-header d-flex flex-wrap justify-content-between align-items-center gap-2">
                        <span class="fw-bold"><i class="bi bi-people text-primary me-2"></i>Registered Citizen Accounts</span>
                        <input type="text" id="wf-citizen-search" class="form-control form-control-fg form-control-sm" style="width:240px;" placeholder="Search citizen name, email, city...">
                    </div>
                    <div class="table-responsive">
                        <table class="table-fg mb-0 align-middle">
                            <thead>
                                <tr>
                                    <th>Citizen Name</th>
                                    <th>Email &amp; Phone</th>
                                    <th>Location</th>
                                    <th class="text-center">Requests (Total / Active / Done)</th>
                                    <th>Account Status</th>
                                    <th class="text-end">Manage</th>
                                </tr>
                            </thead>
                            <tbody id="wf-citizens-tbody">
                                <tr><td colspan="6" class="text-center py-4 text-secondary">Loading citizens...</td></tr>
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>

            <!-- Tab 4: Notifications, Audit Logs & System Activity -->
            <div class="tab-pane fade" id="pane-wf-activity" role="tabpanel">
                <div class="row g-3">
                    <div class="col-lg-4">
                        <div class="fg-card h-100">
                            <div class="fg-card-header d-flex justify-content-between align-items-center">
                                <span class="fw-bold"><i class="bi bi-bell-fill text-danger me-2"></i>Admin Notifications</span>
                                <button type="button" class="btn btn-sm btn-outline-secondary py-0 px-2" onclick="dashboard.markAllNotificationsRead()">Mark All Read</button>
                            </div>
                            <div class="fg-card-body p-3 fg-scrollable" data-lenis-prevent id="wf-notifications-list" style="max-height: 360px; overflow-y: auto;"></div>
                        </div>
                    </div>
                    <div class="col-lg-4">
                        <div class="fg-card h-100">
                            <div class="fg-card-header fw-bold"><i class="bi bi-shield-check text-success me-2"></i>Admin Audit Logs</div>
                            <div class="fg-card-body p-3 fg-scrollable" data-lenis-prevent id="wf-audit-list" style="max-height: 360px; overflow-y: auto;"></div>
                        </div>
                    </div>
                    <div class="col-lg-4">
                        <div class="fg-card h-100">
                            <div class="fg-card-header fw-bold"><i class="bi bi-clock-history text-primary me-2"></i>Request Status Activity</div>
                            <div class="fg-card-body p-3 fg-scrollable" data-lenis-prevent id="wf-activity-list" style="max-height: 360px; overflow-y: auto;"></div>
                        </div>
                    </div>
                </div>
            </div>

            <!-- Tab 5: Authorized Admin System Settings -->
            <div class="tab-pane fade" id="pane-wf-settings" role="tabpanel">
                <div class="fg-card">
                    <div class="fg-card-header d-flex justify-content-between align-items-center flex-wrap gap-2">
                        <div>
                            <span class="fw-bold"><i class="bi bi-sliders text-primary me-2"></i>Authorized System &amp; OTP Delivery Settings</span>
                            <div class="small text-secondary">Sensitive passwords and API keys are encrypted at rest (AES-256-GCM) and never returned in plain text.</div>
                        </div>
                    </div>
                    <div class="fg-card-body p-4">
                        <form id="form-admin-settings" autocomplete="off">
                            <div class="row g-3">
                                <div class="col-12"><h6 class="fw-bold text-uppercase small text-secondary mb-0">Citizen Email OTP (SMTP / Resend)</h6></div>
                                <div class="col-md-4">
                                    <label class="form-label-fg">SMTP Host</label>
                                    <input type="text" id="set-smtp-host" class="form-control form-control-fg form-control-sm" autocomplete="off" placeholder="smtp.gmail.com">
                                </div>
                                <div class="col-md-2">
                                    <label class="form-label-fg">SMTP Port</label>
                                    <input type="text" id="set-smtp-port" class="form-control form-control-fg form-control-sm" autocomplete="off" placeholder="587">
                                </div>
                                <div class="col-md-3">
                                    <label class="form-label-fg">SMTP Username</label>
                                    <input type="text" id="set-smtp-user" class="form-control form-control-fg form-control-sm" autocomplete="off" data-lpignore="true" placeholder="alerts@domain.com">
                                </div>
                                <div class="col-md-3">
                                    <label class="form-label-fg">SMTP Password <span id="flag-smtp-pass" class="badge bg-light text-secondary border ms-1"></span></label>
                                    <input type="password" id="set-smtp-pass" class="form-control form-control-fg form-control-sm" autocomplete="new-password" data-lpignore="true" placeholder="Leave blank to keep existing">
                                </div>
                                <div class="col-md-4">
                                    <label class="form-label-fg">Sender Email (From)</label>
                                    <input type="text" id="set-smtp-from" class="form-control form-control-fg form-control-sm" autocomplete="off" placeholder="noreply@domain.com">
                                </div>
                                <div class="col-md-4">
                                    <label class="form-label-fg">Resend API Key (Optional) <span id="flag-resend" class="badge bg-light text-secondary border ms-1"></span></label>
                                    <input type="password" id="set-resend-key" class="form-control form-control-fg form-control-sm" autocomplete="new-password" data-lpignore="true" placeholder="Leave blank to keep existing">
                                </div>
                                <div class="col-md-4">
                                    <label class="form-label-fg">Resend From Header</label>
                                    <input type="text" id="set-otp-from" class="form-control form-control-fg form-control-sm" autocomplete="off" placeholder="FraudGuard Security <noreply@domain.com>">
                                </div>

                                <div class="col-12 pt-2 border-top"><h6 class="fw-bold text-uppercase small text-secondary mb-0">Citizen SMS OTP (Twilio / Fast2SMS)</h6></div>
                                <div class="col-md-3">
                                    <label class="form-label-fg">Twilio Account SID</label>
                                    <input type="text" id="set-twilio-sid" class="form-control form-control-fg form-control-sm" autocomplete="off" placeholder="ACxxxxxxxx...">
                                </div>
                                <div class="col-md-3">
                                    <label class="form-label-fg">Twilio Auth Token <span id="flag-twilio" class="badge bg-light text-secondary border ms-1"></span></label>
                                    <input type="password" id="set-twilio-token" class="form-control form-control-fg form-control-sm" autocomplete="new-password" data-lpignore="true" placeholder="Leave blank to keep existing">
                                </div>
                                <div class="col-md-3">
                                    <label class="form-label-fg">Twilio From Number</label>
                                    <input type="text" id="set-twilio-from" class="form-control form-control-fg form-control-sm" autocomplete="off" placeholder="+1XXXXXXXXXX">
                                </div>
                                <div class="col-md-3">
                                    <label class="form-label-fg">Fast2SMS API Key <span id="flag-fast2sms" class="badge bg-light text-secondary border ms-1"></span></label>
                                    <input type="password" id="set-fast2sms-key" class="form-control form-control-fg form-control-sm" autocomplete="new-password" data-lpignore="true" placeholder="Leave blank to keep existing">
                                </div>

                                <div class="col-12 pt-2 border-top"><h6 class="fw-bold text-uppercase small text-secondary mb-0">Threat Intel &amp; OAuth Integrations</h6></div>
                                <div class="col-md-4">
                                    <label class="form-label-fg">Google OAuth Client ID</label>
                                    <input type="text" id="set-google-id" class="form-control form-control-fg form-control-sm font-monospace" autocomplete="off" data-lpignore="true" placeholder="123456789-xxxx.apps.googleusercontent.com">
                                </div>
                                <div class="col-md-4">
                                    <label class="form-label-fg">Google Client Secret <span id="flag-google-sec" class="badge bg-light text-secondary border ms-1"></span></label>
                                    <input type="password" id="set-google-secret" class="form-control form-control-fg form-control-sm" autocomplete="new-password" data-lpignore="true" placeholder="Leave blank to keep existing">
                                </div>
                                <div class="col-md-4">
                                    <label class="form-label-fg">Gemini API Key <span id="flag-gemini" class="badge bg-light text-secondary border ms-1"></span></label>
                                    <input type="password" id="set-gemini-key" class="form-control form-control-fg form-control-sm" autocomplete="new-password" data-lpignore="true" placeholder="Leave blank to keep existing">
                                </div>
                                <div class="col-md-6">
                                    <label class="form-label-fg">VirusTotal API Key <span id="flag-vt" class="badge bg-light text-secondary border ms-1"></span></label>
                                    <input type="password" id="set-vt-key" class="form-control form-control-fg form-control-sm" autocomplete="new-password" data-lpignore="true" placeholder="Leave blank to keep existing">
                                </div>
                                <div class="col-md-6">
                                    <label class="form-label-fg">Google Safe Browsing Key <span id="flag-gsb" class="badge bg-light text-secondary border ms-1"></span></label>
                                    <input type="password" id="set-gsb-key" class="form-control form-control-fg form-control-sm" autocomplete="new-password" data-lpignore="true" placeholder="Leave blank to keep existing">
                                </div>
                            </div>
                            <div class="text-end mt-4">
                                <button type="submit" id="btn-save-settings" class="btn-fg-primary btn-sm px-4 py-2">
                                    <i class="bi bi-shield-check me-1"></i>Save Encrypted Settings
                                </button>
                            </div>
                        </form>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<!-- Add New Officer Modal -->
<div class="modal fade" id="modal-create-officer" tabindex="-1" aria-hidden="true">
    <div class="modal-dialog">
        <div class="modal-content modal-content-fg">
            <form id="form-create-officer" autocomplete="off">
                <div class="modal-header modal-header-fg">
                    <h5 class="modal-title fw-bold mb-0"><i class="bi bi-person-plus-fill text-primary me-2"></i>Add Investigating Officer</h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
                </div>
                <div class="modal-body p-4">
                    <div class="row g-3">
                        <div class="col-md-6">
                            <label class="form-label-fg">Full Name <span class="text-danger">*</span></label>
                            <input type="text" id="new-off-name" class="form-control form-control-fg" required autocomplete="off" placeholder="Investigator full name">
                        </div>
                        <div class="col-md-6">
                            <label class="form-label-fg">Real Email Address <span class="text-danger">*</span></label>
                            <input type="email" id="new-off-email" class="form-control form-control-fg" required autocomplete="off" placeholder="Enter real email (e.g. name@gmail.com)">
                        </div>
                        <div class="col-md-6">
                            <label class="form-label-fg">Password (8+ chars) <span class="text-danger">*</span></label>
                            <input type="password" id="new-off-password" class="form-control form-control-fg" required minlength="8" autocomplete="new-password" placeholder="Enter password">
                        </div>
                        <div class="col-md-6">
                            <label class="form-label-fg">Mobile Number</label>
                            <input type="tel" id="new-off-phone" class="form-control form-control-fg" placeholder="+91 98XXXXXXXX">
                        </div>
                        <div class="col-md-6">
                            <label class="form-label-fg">Designation</label>
                            <input type="text" id="new-off-designation" class="form-control form-control-fg" value="Cyber Crime Inspector">
                        </div>
                        <div class="col-md-6">
                            <label class="form-label-fg">Department</label>
                            <input type="text" id="new-off-department" class="form-control form-control-fg" value="Cyber Defense Unit">
                        </div>
                        <div class="col-md-8">
                            <label class="form-label-fg">Service Area</label>
                            <input type="text" id="new-off-area" class="form-control form-control-fg" value="All India">
                        </div>
                        <div class="col-md-4">
                            <label class="form-label-fg">Max Cases</label>
                            <input type="number" id="new-off-max" class="form-control form-control-fg" value="8" min="1" max="50">
                        </div>
                    </div>
                </div>
                <div class="modal-footer modal-footer-fg">
                    <button type="button" class="btn btn-sm btn-outline-secondary" data-bs-dismiss="modal">Cancel</button>
                    <button type="submit" id="btn-submit-create-officer" class="btn-fg-primary btn-sm px-4 py-1">Create Officer Account</button>
                </div>
            </form>
        </div>
    </div>
</div>

<!-- Assign / Reassign Officer Modal -->
<div class="modal fade" id="modal-assign-officer" tabindex="-1" aria-hidden="true">
    <div class="modal-dialog modal-lg modal-dialog-scrollable">
        <div class="modal-content modal-content-fg">
            <form id="form-assign-officer">
                <div class="modal-header modal-header-fg">
                    <div>
                        <span class="badge badge-status-investigating font-monospace me-2" id="assign-ref-badge"></span>
                        <span class="small fw-semibold text-secondary" id="assign-mode-label">Assign Request to Officer</span>
                        <h5 class="modal-title fw-bold mb-0 mt-1" style="color: var(--fg-navy-primary);" id="assign-req-title"></h5>
                    </div>
                    <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
                </div>
                <div class="modal-body p-4">
                    <input type="hidden" id="assign-request-id" value="">
                    <input type="hidden" id="assign-expected-version" value="">

                    <div id="assign-req-summary" class="p-3 rounded border mb-3 small" style="background-color:#FAFCFD;"></div>

                    <div class="row g-3 mb-3">
                        <div class="col-md-12">
                            <label for="assign-officer-select" class="form-label-fg">Select Eligible Officer <span class="text-danger">*</span></label>
                            <select id="assign-officer-select" class="form-select form-select-fg" required></select>
                            <small class="text-secondary">Shows officer code, department, area, duty availability, and live active workload.</small>
                        </div>
                        <div class="col-md-12">
                            <label for="assign-instructions" class="form-label-fg">Operational Instructions / Notes for Officer</label>
                            <textarea id="assign-instructions" class="form-control form-control-fg" rows="2" placeholder="Specify priority verification steps, lien coordination, or citizen contact instructions..."></textarea>
                        </div>
                    </div>

                    <h6 class="fw-bold small text-uppercase text-secondary mb-2">Previous Assignment History for This Request</h6>
                    <div id="assign-history-list" class="small border rounded p-2" style="max-height:170px; overflow-y:auto; background-color:#FCFDFF;"></div>
                </div>
                <div class="modal-footer modal-footer-fg">
                    <button type="button" class="btn btn-sm btn-outline-secondary" data-bs-dismiss="modal">Cancel</button>
                    <button type="submit" id="btn-submit-assignment" class="btn-fg-primary btn-sm px-4 py-1">
                        <i class="bi bi-check2-circle me-1"></i>Confirm Assignment
                    </button>
                </div>
            </form>
        </div>
    </div>
</div>

<!-- Incident Dossier Modal -->
<div class="modal fade" id="modal-incident-detail" tabindex="-1" aria-hidden="true">
    <div class="modal-dialog modal-lg modal-dialog-scrollable">
        <div class="modal-content modal-content-fg">
            <div class="modal-header modal-header-fg">
                <div>
                    <div class="d-flex align-items-center gap-2 mb-1">
                        <span class="badge badge-status-neutral font-monospace" id="modal-detail-ref"></span>
                        <span id="modal-detail-sev"></span>
                        <span id="modal-detail-status"></span>
                    </div>
                    <h5 class="modal-title fw-bold mb-0" style="color: var(--fg-navy-primary);" id="modal-detail-title"></h5>
                </div>
                <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
            </div>
            <div class="modal-body p-4">
                
                <!-- Quick Meta Grid -->
                <div class="row g-3 p-3 rounded mb-4" style="background-color: #F8FAFB; border: 1px solid var(--fg-border);">
                    <div class="col-sm-6 col-md-3">
                        <small class="text-secondary d-block">Threat Category</small>
                        <span class="fw-semibold" style="color: var(--fg-navy-primary);" id="modal-detail-cat"></span>
                    </div>
                    <div class="col-sm-6 col-md-3">
                        <small class="text-secondary d-block">Financial Loss</small>
                        <span class="fw-bold font-monospace" style="color: var(--fg-accent-green);" id="modal-detail-loss"></span>
                    </div>
                    <div class="col-sm-6 col-md-3">
                        <small class="text-secondary d-block">Calculated Risk</small>
                        <span id="modal-detail-risk"></span>
                    </div>
                    <div class="col-sm-6 col-md-3">
                        <small class="text-secondary d-block">Incident Timestamp</small>
                        <span class="small fw-semibold" style="color: var(--fg-navy-primary);" id="modal-detail-date"></span>
                    </div>
                </div>

                <!-- Incident Narrative -->
                <h6 class="fw-bold text-uppercase mb-2" style="color: var(--fg-navy-primary); letter-spacing: 0.05em; font-size: 0.85rem;">Incident Narrative & Impact</h6>
                <p class="p-3 rounded border mb-4" style="background-color: #FAFCFD; border-color: var(--fg-border) !important; color: var(--fg-text-main); font-size: 0.92rem; line-height: 1.6;" id="modal-detail-desc"></p>

                <!-- IOC Suspect Indicators Box -->
                <h6 class="fw-bold text-uppercase mb-2" style="color: var(--fg-navy-primary); letter-spacing: 0.05em; font-size: 0.85rem;">Digital IOCs & Suspect Intelligence</h6>
                <div class="evidence-box mb-4" id="modal-detail-suspect"></div>

                <!-- Attribution & Reporter -->
                <div class="row g-3 mb-4">
                    <div class="col-md-6">
                        <div class="p-3 rounded border" style="background-color: #FAFCFD; border-color: var(--fg-border) !important;">
                            <small class="text-secondary d-block mb-1">Reporter / Source</small>
                            <span class="fw-semibold small" style="color: var(--fg-navy-primary);" id="modal-detail-reporter"></span>
                        </div>
                    </div>
                    <div class="col-md-6">
                        <div class="p-3 rounded border" style="background-color: #FAFCFD; border-color: var(--fg-border) !important;">
                            <small class="text-secondary d-block mb-1">Assigned Investigator</small>
                            <span class="fw-semibold small" style="color: var(--fg-navy-primary);" id="modal-detail-investigator"></span>
                            <div class="text-muted small mt-1">Report IP: <span class="font-monospace" id="modal-detail-ip"></span></div>
                        </div>
                    </div>
                </div>

                <!-- Chronological Audit Timeline -->
                <h6 class="fw-bold text-uppercase mb-3" style="color: var(--fg-navy-primary); letter-spacing: 0.05em; font-size: 0.85rem;">Investigation Timeline & Audit Trail</h6>
                <ul class="timeline-list mb-4" id="modal-timeline-list"></ul>

                <!-- Add Note Form -->
                <div class="p-3 rounded" style="background-color: #F8FAFB; border: 1px solid var(--fg-border);">
                    <h6 class="fw-bold mb-2" style="color: var(--fg-navy-primary); font-size: 0.9rem;"><i class="bi bi-chat-left-text me-1 text-primary"></i>Append Investigation Finding</h6>
                    <form id="form-add-note">
                        <input type="hidden" id="note-incident-id" value="">
                        <div class="row g-2 mb-2">
                            <div class="col-md-4">
                                <input type="text" id="note-author" class="form-control form-control-fg form-control-sm" placeholder="Analyst Name" value="Lead SOC Analyst">
                            </div>
                            <div class="col-md-8">
                                <input type="text" id="note-content" class="form-control form-control-fg form-control-sm" placeholder="Enter findings, bank lien status, or IOC updates..." required>
                            </div>
                        </div>
                        <div class="text-end">
                            <button type="submit" id="btn-submit-note" class="btn-fg-primary btn-sm py-1 px-3">
                                <i class="bi bi-plus-circle me-1"></i>Add Finding
                            </button>
                        </div>
                    </form>
                </div>

            </div>
            <div class="modal-footer modal-footer-fg">
                <button type="button" class="btn btn-sm btn-outline-secondary" data-bs-dismiss="modal">Close</button>
            </div>
        </div>
    </div>
</div>

<!-- Triage / Update Status Modal -->
<div class="modal fade" id="modal-triage" tabindex="-1" aria-hidden="true">
    <div class="modal-dialog">
        <div class="modal-content modal-content-fg">
            <form id="form-triage">
                <div class="modal-header modal-header-fg">
                    <div>
                        <div class="d-flex align-items-center gap-2 mb-1">
                            <span class="badge badge-status-investigating font-monospace" id="triage-ref-badge"></span>
                            <span class="fw-semibold small" style="color: var(--fg-navy-primary);">Triage & Case Assignment</span>
                        </div>
                        <h5 class="modal-title fw-bold" style="color: var(--fg-navy-primary);" id="triage-incident-title"></h5>
                    </div>
                    <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
                </div>
                <div class="modal-body p-4">
                    <input type="hidden" id="triage-incident-id" value="">

                    <div class="mb-3">
                        <label for="triage-status" class="form-label-fg">Investigation Status</label>
                        <select id="triage-status" class="form-select form-select-fg" required>
                            <?php foreach (INCIDENT_STATUSES as $st => $m): ?>
                                <option value="<?= $st ?>"><?= $st ?></option>
                            <?php endforeach; ?>
                        </select>
                    </div>

                    <div class="mb-3">
                        <label for="triage-severity" class="form-label-fg">Adjust Urgency / Severity</label>
                        <select id="triage-severity" class="form-select form-select-fg" required>
                            <?php foreach (SEVERITY_LEVELS as $lvl => $m): ?>
                                <option value="<?= $lvl ?>"><?= $lvl ?></option>
                            <?php endforeach; ?>
                        </select>
                    </div>

                    <div class="mb-3">
                        <label for="triage-investigator" class="form-label-fg">Assigned Cyber Cell Unit / Officer</label>
                        <input type="text" id="triage-investigator" class="form-control form-control-fg"
                               placeholder="Enter assigned officer or unit name">
                    </div>

                    <div class="mb-3">
                        <label for="triage-note" class="form-label-fg">Triage Action Note & Rationale</label>
                        <textarea id="triage-note" class="form-control form-control-fg" rows="3" 
                                  placeholder="Document reasoning for status update, 1930 liaison, or bank account freezing action..."></textarea>
                    </div>
                </div>
                <div class="modal-footer modal-footer-fg">
                    <button type="button" class="btn btn-sm btn-outline-secondary" data-bs-dismiss="modal">Cancel</button>
                    <button type="submit" id="btn-submit-triage" class="btn-fg-primary btn-sm py-1 px-3">Save Updates</button>
                </div>
            </form>
        </div>
    </div>
</div>

<script src="assets/js/dashboard.js"></script>

<?php include __DIR__ . '/includes/footer.php'; ?>
