<?php
/**
 * FraudGuard - Module 10: Admin Threat Intelligence & Detection Monitoring Dashboard
 * Strictly restricted to Level 3 SOC Administrators (role === 'admin').
 */
require_once __DIR__ . '/includes/engine/autoload.php';
require_once __DIR__ . '/auth/auth.php';

$adminUser = requireAdmin('admin-login.php');
include __DIR__ . '/includes/header.php';
include __DIR__ . '/includes/detection_nav.php';
?>

<div class="container-fluid px-lg-4 py-4">
    <div class="fg-page-banner d-flex flex-wrap justify-content-between align-items-center gap-3">
        <div class="position-relative" style="z-index: 2;">
            <div class="d-flex align-items-center gap-2 mb-1">
                <span class="live-beacon critical"></span>
                <span class="small fw-bold text-uppercase text-danger" style="letter-spacing: 0.05em;">Level 3 SOC Command &bull; Admin Only</span>
                <span class="badge bg-white bg-opacity-10 text-white border border-white border-opacity-25">Threat Intelligence &amp; Detection Monitoring</span>
            </div>
            <h1 class="h3 fw-bold mb-1">Admin Threat Intelligence Dashboard</h1>
            <p class="small mb-0">
                Database-driven detection telemetry, daily/weekly/monthly scan volumes, fraud indicator verification queue, and administrative audit logs.
            </p>
        </div>
        <div class="d-flex gap-2 position-relative" style="z-index: 2;">
            <a href="dashboard.php" class="btn btn-sm btn-outline-secondary">
                <i class="bi bi-speedometer2 me-1"></i>SOC Incident Queue
            </a>
            <button type="button" class="btn-fg-primary btn-sm px-3" onclick="AdminIntel.refreshAll()">
                <i class="bi bi-arrow-repeat me-1"></i>Refresh Telemetry
            </button>
        </div>
    </div>

    <!-- KPI Row 1: Detection Scans & Risk Totals -->
    <div class="row g-3 mb-3">
        <div class="col-6 col-lg-3">
            <div class="kpi-tile kpi-navy">
                <div>
                    <div class="kpi-label">Total Detection Scans</div>
                    <div class="kpi-value" id="ati-total">&mdash;</div>
                </div>
                <div class="kpi-foot" id="ati-periods">Daily: 0 &bull; Weekly: 0 &bull; Monthly: 0</div>
            </div>
        </div>
        <div class="col-6 col-lg-3">
            <div class="kpi-tile kpi-amber">
                <div>
                    <div class="kpi-label">Suspicious Detections</div>
                    <div class="kpi-value text-warning" id="ati-suspicious">&mdash;</div>
                </div>
                <div class="kpi-foot"><i class="bi bi-exclamation-triangle text-warning"></i>Medium risk (30–59)</div>
            </div>
        </div>
        <div class="col-6 col-lg-3">
            <div class="kpi-tile kpi-danger">
                <div>
                    <div class="kpi-label">High &amp; Critical Detections</div>
                    <div class="kpi-value text-danger" id="ati-highcrit">&mdash;</div>
                </div>
                <div class="kpi-foot" id="ati-highcrit-split">High: 0 &bull; Critical: 0</div>
            </div>
        </div>
        <div class="col-6 col-lg-3">
            <div class="kpi-tile kpi-green">
                <div>
                    <div class="kpi-label">Verified Threat Indicators</div>
                    <div class="kpi-value text-green" id="ati-verified-ind">&mdash;</div>
                </div>
                <div class="kpi-foot" id="ati-pending-ind">Pending review: 0 indicators</div>
            </div>
        </div>
    </div>

    <!-- Module Breakdown Strip -->
    <div class="row g-2 mb-4">
        <div class="col-4 col-md-2">
            <div class="p-2 rounded bg-white border text-center small">
                <div class="text-secondary">Email Scans</div>
                <div class="fw-bold fs-5" id="ati-m-email">0</div>
            </div>
        </div>
        <div class="col-4 col-md-2">
            <div class="p-2 rounded bg-white border text-center small">
                <div class="text-secondary">QR Scans</div>
                <div class="fw-bold fs-5" id="ati-m-qr">0</div>
            </div>
        </div>
        <div class="col-4 col-md-2">
            <div class="p-2 rounded bg-white border text-center small">
                <div class="text-secondary">URL Checks</div>
                <div class="fw-bold fs-5" id="ati-m-url">0</div>
            </div>
        </div>
        <div class="col-4 col-md-2">
            <div class="p-2 rounded bg-white border text-center small">
                <div class="text-secondary">Phone Checks</div>
                <div class="fw-bold fs-5" id="ati-m-phone">0</div>
            </div>
        </div>
        <div class="col-4 col-md-2">
            <div class="p-2 rounded bg-white border text-center small">
                <div class="text-secondary">UPI Checks</div>
                <div class="fw-bold fs-5" id="ati-m-upi">0</div>
            </div>
        </div>
        <div class="col-4 col-md-2">
            <div class="p-2 rounded bg-white border text-center small">
                <div class="text-secondary">Image OCR</div>
                <div class="fw-bold fs-5" id="ati-m-image">0</div>
            </div>
        </div>
    </div>

    <!-- Charts Row -->
    <div class="row g-3 mb-4">
        <div class="col-lg-5">
            <div class="fg-card h-100">
                <div class="fg-card-header">
                    <span class="fw-bold small" style="color: var(--fg-navy-primary);"><i class="bi bi-graph-up text-primary me-1"></i>7-Day Detection Scan Activity</span>
                </div>
                <div class="fg-card-body p-3">
                    <div style="height: 220px;"><canvas id="chart-ati-daily"></canvas></div>
                </div>
            </div>
        </div>
        <div class="col-lg-4">
            <div class="fg-card h-100">
                <div class="fg-card-header">
                    <span class="fw-bold small" style="color: var(--fg-navy-primary);"><i class="bi bi-bar-chart text-primary me-1"></i>Detection Type Distribution</span>
                </div>
                <div class="fg-card-body p-3">
                    <div style="height: 220px;"><canvas id="chart-ati-types"></canvas></div>
                </div>
            </div>
        </div>
        <div class="col-lg-3">
            <div class="fg-card h-100">
                <div class="fg-card-header">
                    <span class="fw-bold small" style="color: var(--fg-navy-primary);"><i class="bi bi-pie-chart text-danger me-1"></i>Risk Distribution</span>
                </div>
                <div class="fg-card-body p-3">
                    <div style="height: 220px;"><canvas id="chart-ati-risk"></canvas></div>
                </div>
            </div>
        </div>
    </div>

    <!-- Fraud Indicator Verification & Governance Queue -->
    <div class="fg-card mb-4">
        <div class="fg-card-header d-flex flex-wrap justify-content-between align-items-center gap-2">
            <div>
                <h5 class="fw-bold mb-0" style="color: var(--fg-navy-primary); font-size: 1rem;">
                    <i class="bi bi-shield-check text-success me-2"></i>Fraud Indicator Verification Queue
                </h5>
                <small class="text-secondary">Review reported phone numbers, UPI IDs, URLs, and email domains. Only admins can mark indicators as verified.</small>
            </div>
            <div class="d-flex gap-2 flex-wrap">
                <input type="text" id="ind-search" class="form-control form-control-fg form-control-sm" style="width: 190px;" placeholder="Search indicator...">
                <select id="ind-type" class="form-select form-select-fg form-select-sm" style="width: 140px;">
                    <option value="all">All Types</option>
                    <option value="phone">Phone</option>
                    <option value="upi">UPI ID</option>
                    <option value="url">URL / Domain</option>
                    <option value="email_domain">Email Domain</option>
                </select>
                <select id="ind-status" class="form-select form-select-fg form-select-sm" style="width: 140px;">
                    <option value="all">All Statuses</option>
                    <option value="pending">Pending</option>
                    <option value="verified">Verified</option>
                    <option value="disputed">Disputed</option>
                    <option value="safe">Safe</option>
                </select>
            </div>
        </div>
        <div class="table-responsive">
            <table class="table-fg">
                <thead>
                    <tr>
                        <th>Type</th>
                        <th>Indicator</th>
                        <th>Category</th>
                        <th class="text-center">Reports (Ver / Pend / Disp)</th>
                        <th>Status</th>
                        <th>Last Reported</th>
                        <th class="text-end">Admin Action</th>
                    </tr>
                </thead>
                <tbody id="ati-indicators-body">
                    <tr><td colspan="7" class="text-center py-4 text-secondary">Loading threat indicators...</td></tr>
                </tbody>
            </table>
        </div>
    </div>

    <!-- Recent Suspicious Activity & Admin Audit Logs -->
    <div class="row g-4">
        <div class="col-lg-6">
            <div class="fg-card h-100">
                <div class="fg-card-header">
                    <h6 class="fw-bold mb-0" style="color: var(--fg-navy-primary);"><i class="bi bi-activity text-danger me-2"></i>Recent Suspicious &amp; High-Risk Scans</h6>
                </div>
                <div class="table-responsive">
                    <table class="table-fg">
                        <thead>
                            <tr>
                                <th>Scan Ref</th>
                                <th>Module</th>
                                <th>Target</th>
                                <th>Risk</th>
                            </tr>
                        </thead>
                        <tbody id="ati-recent-body"></tbody>
                    </table>
                </div>
            </div>
        </div>

        <div class="col-lg-6">
            <div class="fg-card h-100">
                <div class="fg-card-header">
                    <h6 class="fw-bold mb-0" style="color: var(--fg-navy-primary);"><i class="bi bi-journal-check text-primary me-2"></i>Administrator Audit Logs</h6>
                </div>
                <div class="table-responsive">
                    <table class="table-fg">
                        <thead>
                            <tr>
                                <th>Admin</th>
                                <th>Action</th>
                                <th>Target</th>
                                <th>Change</th>
                                <th>Timestamp</th>
                            </tr>
                        </thead>
                        <tbody id="ati-audit-body"></tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>
</div>

<!-- Modal: Review & Update Fraud Indicator -->
<div class="modal fade" id="modal-ind-review" tabindex="-1" aria-hidden="true">
    <div class="modal-dialog modal-lg">
        <div class="modal-content modal-content-fg">
            <form onsubmit="AdminIntel.saveIndicatorReview(event)">
                <div class="modal-header modal-header-fg">
                    <div>
                        <span id="rev-ind-type" class="badge badge-status-neutral me-2"></span>
                        <h5 class="modal-title fw-bold mt-1 mb-0 font-monospace" id="rev-ind-value"></h5>
                    </div>
                    <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
                </div>
                <div class="modal-body p-4">
                    <input type="hidden" id="rev-ind-id">
                    <h6 class="small fw-bold text-uppercase mb-2">Submitted Evidence &amp; User Reports</h6>
                    <div id="rev-reports-list" class="mb-3" style="max-height: 220px; overflow-y: auto;"></div>

                    <div class="row g-3">
                        <div class="col-md-5">
                            <label class="form-label-fg">Verification Status</label>
                            <select id="rev-status" class="form-select form-select-fg" required>
                                <option value="verified">Verified Fraud Indicator</option>
                                <option value="pending">Pending Investigation</option>
                                <option value="disputed">Disputed / Inconclusive</option>
                                <option value="safe">Verified Safe / False Alarm</option>
                            </select>
                        </div>
                        <div class="col-md-7">
                            <label class="form-label-fg">Admin Investigation Notes</label>
                            <input type="text" id="rev-notes" class="form-control form-control-fg" placeholder="Document verification rationale...">
                        </div>
                    </div>
                </div>
                <div class="modal-footer modal-footer-fg">
                    <button type="button" class="btn btn-sm btn-outline-secondary" data-bs-dismiss="modal">Cancel</button>
                    <button type="submit" class="btn-fg-primary btn-sm px-3">Save Verification Status</button>
                </div>
            </form>
        </div>
    </div>
</div>

<script>
const AdminIntel = {
    charts: { daily: null, types: null, risk: null },

    init() {
        document.getElementById('ind-search')?.addEventListener('input', () => this.loadIndicators());
        document.getElementById('ind-type')?.addEventListener('change', () => this.loadIndicators());
        document.getElementById('ind-status')?.addEventListener('change', () => this.loadIndicators());
        this.refreshAll();
    },

    refreshAll() {
        this.loadOverview();
        this.loadIndicators();
        this.loadAuditLogs();
    },

    async loadOverview() {
        try {
            const resp = await fetch('api/admin_threat_intel.php?action=overview');
            const res = await resp.json();
            if (!res.success) return;
            const s = res.summary;

            document.getElementById('ati-total').textContent = s.total_scans;
            document.getElementById('ati-periods').textContent = `Daily: ${s.daily_scans} • Weekly: ${s.weekly_scans} • Monthly: ${s.monthly_scans}`;
            document.getElementById('ati-suspicious').textContent = s.suspicious_count;
            document.getElementById('ati-highcrit').textContent = s.high_risk_count + s.critical_count;
            document.getElementById('ati-highcrit-split').textContent = `High: ${s.high_risk_count} • Critical: ${s.critical_count}`;
            document.getElementById('ati-verified-ind').textContent = s.verified_indicators;
            document.getElementById('ati-pending-ind').textContent = `Pending indicators: ${s.pending_indicators} (${s.pending_reports} reports)`;

            document.getElementById('ati-m-email').textContent = s.email_scans;
            document.getElementById('ati-m-qr').textContent = s.qr_scans;
            document.getElementById('ati-m-url').textContent = s.url_scans;
            document.getElementById('ati-m-phone').textContent = s.phone_scans;
            document.getElementById('ati-m-upi').textContent = s.upi_scans;
            document.getElementById('ati-m-image').textContent = s.image_scans;

            // Recent suspicious table
            const recBody = document.getElementById('ati-recent-body');
            recBody.innerHTML = (res.recent_suspicious || []).map(r => `
                <tr>
                    <td class="font-monospace small fw-bold"><a href="detection-history.php?scan_ref=${encodeURIComponent(r.scan_ref)}">${App.escapeHtml(r.scan_ref)}</a></td>
                    <td><span class="badge badge-status-neutral">${App.escapeHtml(r.detection_type)}</span></td>
                    <td class="small text-truncate" style="max-width:190px;">${App.escapeHtml(r.input_summary)}</td>
                    <td>${App.getRiskLevelBadge(r.risk_level)} <small class="fw-bold">${r.risk_score}</small></td>
                </tr>
            `).join('') || '<tr><td colspan="4" class="text-center py-3 text-secondary small">No suspicious scans logged yet.</td></tr>';

            this.renderCharts(res);
        } catch (e) {
            console.error(e);
        }
    },

    renderCharts(res) {
        const s = res.summary;
        const daily = res.daily_series || [];

        this.charts.daily?.destroy();
        const dCtx = document.getElementById('chart-ati-daily')?.getContext('2d');
        if (dCtx) {
            this.charts.daily = new Chart(dCtx, {
                type: 'line',
                data: {
                    labels: daily.map(d => d.label),
                    datasets: [
                        { label: 'Total Scans', data: daily.map(d => d.total), borderColor: '#1E4055', backgroundColor: 'rgba(30,64,85,0.08)', fill: true, tension: 0.3 },
                        { label: 'High/Critical', data: daily.map(d => d.high_crit), borderColor: '#C74646', tension: 0.3 }
                    ]
                },
                options: { responsive: true, maintainAspectRatio: false, scales: { y: { beginAtZero: true, ticks: { stepSize: 1 } } } }
            });
        }

        this.charts.types?.destroy();
        const tCtx = document.getElementById('chart-ati-types')?.getContext('2d');
        if (tCtx) {
            this.charts.types = new Chart(tCtx, {
                type: 'bar',
                data: {
                    labels: ['Email', 'QR', 'URL', 'Phone', 'UPI', 'Image'],
                    datasets: [{
                        label: 'Scans',
                        data: [s.email_scans, s.qr_scans, s.url_scans, s.phone_scans, s.upi_scans, s.image_scans],
                        backgroundColor: ['#142B3B', '#1E4055', '#D99027', '#C74646', '#2E7D62', '#5A7587'],
                        borderRadius: 4
                    }]
                },
                options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true, ticks: { stepSize: 1 } } } }
            });
        }

        this.charts.risk?.destroy();
        const rCtx = document.getElementById('chart-ati-risk')?.getContext('2d');
        if (rCtx) {
            this.charts.risk = new Chart(rCtx, {
                type: 'doughnut',
                data: {
                    labels: ['Critical', 'High', 'Medium', 'Low', 'Inconclusive'],
                    datasets: [{
                        data: [s.critical_count, s.high_risk_count, s.suspicious_count, s.low_risk_count, s.inconclusive_count],
                        backgroundColor: ['#C74646', '#D99027', '#1E4055', '#2E7D62', '#8E9EA8']
                    }]
                },
                options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: 'bottom', labels: { boxWidth: 10, font: { size: 10 } } } } }
            });
        }
    },

    async loadIndicators() {
        const search = document.getElementById('ind-search')?.value.trim() || '';
        const type = document.getElementById('ind-type')?.value || 'all';
        const status = document.getElementById('ind-status')?.value || 'all';
        const params = new URLSearchParams({ action: 'indicators', search, type, status });

        const resp = await fetch(`api/admin_threat_intel.php?${params.toString()}`);
        const res = await resp.json();
        const tbody = document.getElementById('ati-indicators-body');
        if (!res.success) return;

        tbody.innerHTML = (res.data || []).map(ind => {
            const stBadge = ind.verification_status === 'verified' ? 'bg-danger'
                : (ind.verification_status === 'pending' ? 'bg-warning text-dark'
                : (ind.verification_status === 'safe' ? 'bg-success' : 'bg-secondary'));
            return `
                <tr>
                    <td><span class="badge badge-status-neutral text-uppercase">${App.escapeHtml(ind.indicator_type)}</span></td>
                    <td class="font-monospace fw-bold small">${App.escapeHtml(ind.normalized_value)}</td>
                    <td class="small">${App.escapeHtml(ind.primary_category || 'other')}</td>
                    <td class="text-center small"><strong>${ind.total_reports}</strong> (${ind.verified_reports} / ${ind.pending_reports} / ${ind.disputed_reports})</td>
                    <td><span class="badge ${stBadge}">${App.escapeHtml(ind.verification_status)}</span></td>
                    <td class="small text-secondary">${App.escapeHtml(ind.last_reported_at || ind.updated_at || '')}</td>
                    <td class="text-end">
                        <button type="button" class="btn btn-sm btn-outline-primary py-0 px-2" onclick="AdminIntel.openReview(${ind.id})">
                            <i class="bi bi-pencil-square me-1"></i>Review
                        </button>
                    </td>
                </tr>
            `;
        }).join('') || '<tr><td colspan="7" class="text-center py-4 text-secondary">No indicators match filters.</td></tr>';
    },

    async openReview(id) {
        const resp = await fetch(`api/admin_threat_intel.php?action=indicator_detail&id=${id}`);
        const res = await resp.json();
        if (!res.success) { alert(res.error); return; }
        const ind = res.data;

        document.getElementById('rev-ind-id').value = ind.id;
        document.getElementById('rev-ind-type').textContent = ind.indicator_type.toUpperCase();
        document.getElementById('rev-ind-value').textContent = ind.normalized_value;
        document.getElementById('rev-status').value = ind.verification_status;
        document.getElementById('rev-notes').value = ind.risk_notes || '';

        document.getElementById('rev-reports-list').innerHTML = (ind.reports || []).map(r => `
            <div class="p-2 rounded border bg-light mb-2 small">
                <div class="d-flex justify-content-between">
                    <strong>${App.escapeHtml(r.category)}</strong>
                    <span class="badge bg-secondary">${App.escapeHtml(r.status)}</span>
                </div>
                <div class="text-secondary mt-1">${App.escapeHtml(r.description)}</div>
                ${r.evidence_text ? `<div class="font-monospace text-muted mt-1" style="font-size:0.75rem;">Evidence: ${App.escapeHtml(r.evidence_text)}</div>` : ''}
            </div>
        `).join('') || '<div class="small text-secondary">No detailed reports attached.</div>';

        new bootstrap.Modal(document.getElementById('modal-ind-review')).show();
    },

    async saveIndicatorReview(e) {
        e.preventDefault();
        const res = await App.postJson('api/admin_threat_intel.php', {
            indicator_id: document.getElementById('rev-ind-id').value,
            verification_status: document.getElementById('rev-status').value,
            risk_notes: document.getElementById('rev-notes').value.trim()
        });
        if (res.success) {
            bootstrap.Modal.getInstance(document.getElementById('modal-ind-review'))?.hide();
            App.showToast('INDICATOR UPDATED', res.message, 'success');
            this.refreshAll();
        } else {
            alert(res.error || 'Failed to update indicator.');
        }
    },

    async loadAuditLogs() {
        const resp = await fetch('api/admin_threat_intel.php?action=audit_logs');
        const res = await resp.json();
        const tbody = document.getElementById('ati-audit-body');
        if (!res.success) return;

        tbody.innerHTML = (res.data || []).map(l => `
            <tr>
                <td class="small fw-semibold">${App.escapeHtml(l.admin_name)}</td>
                <td><span class="badge badge-status-neutral">${App.escapeHtml(l.action)}</span></td>
                <td class="small font-monospace text-truncate" style="max-width:140px;">${App.escapeHtml(l.target_id)}</td>
                <td class="small">${App.escapeHtml(l.old_value || '')} &rarr; <strong>${App.escapeHtml(l.new_value || '')}</strong></td>
                <td class="small text-secondary">${App.escapeHtml(l.created_at)}</td>
            </tr>
        `).join('') || '<tr><td colspan="5" class="text-center py-3 text-secondary small">No admin audit actions recorded yet.</td></tr>';
    }
};

document.addEventListener('DOMContentLoaded', () => AdminIntel.init());
</script>

<?php include __DIR__ . '/includes/footer.php'; ?>
