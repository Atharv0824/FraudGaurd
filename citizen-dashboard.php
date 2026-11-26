<?php
/**
 * FraudGuard - Citizen Request & Tracking Portal
 * Restricted strictly to authenticated 'citizen' accounts.
 */
require_once __DIR__ . '/config/database.php';
require_once __DIR__ . '/config/constants.php';
require_once __DIR__ . '/auth/auth.php';
require_once __DIR__ . '/includes/security.php';

$user = requireRole(['citizen'], 'login.php');
$csrfToken = fg_csrf_token();

include __DIR__ . '/includes/header.php';
?>

<div class="container-fluid px-lg-4 py-3">
    <!-- Citizen Portal Banner -->
    <div class="fg-page-banner d-flex flex-wrap align-items-center justify-content-between gap-3">
        <div class="position-relative" style="z-index:2;">
            <div class="d-flex align-items-center gap-2 mb-1 flex-wrap">
                <span class="badge bg-success bg-opacity-25 text-white border border-success border-opacity-50">CITIZEN PORTAL</span>
                <span class="small text-light opacity-75">
                    <i class="bi bi-geo-alt me-1"></i><?= htmlspecialchars($user['location'] ?? 'India') ?>
                </span>
            </div>
            <h2 class="h3 fw-bold mb-0">My Fraud &amp; Service Requests</h2>
            <div class="small mt-1" style="color:#B4C6D4;">
                Welcome, <?= htmlspecialchars($user['name']) ?> (<?= htmlspecialchars($user['email']) ?>) &bull; Track officer assignment &amp; live resolution status
            </div>
        </div>

        <div class="d-flex align-items-center gap-2 flex-wrap position-relative" style="z-index:2;">
            <a href="index.php#report-section" class="btn-fg-primary btn-sm px-3 py-1">
                <i class="bi bi-plus-circle me-1"></i>Submit New Request
            </a>
            <a href="fraud-detection.php" class="btn btn-sm btn-outline-light">
                <i class="bi bi-radar me-1"></i>Detection Centre
            </a>
            <button type="button" class="btn btn-sm btn-outline-light" onclick="citizenApp.refreshAll()">
                <i class="bi bi-arrow-clockwise"></i>
            </button>
        </div>
    </div>

    <input type="hidden" id="citizen-csrf-token" value="<?= htmlspecialchars($csrfToken) ?>">

    <!-- Citizen KPIs -->
    <div class="row g-3 mb-4">
        <div class="col-6 col-md-3"><div class="kpi-tile kpi-navy"><div class="kpi-label">Total Submitted</div><div class="kpi-value" id="cit-kpi-total">&mdash;</div></div></div>
        <div class="col-6 col-md-3"><div class="kpi-tile kpi-amber"><div class="kpi-label">New / Pending Assignment</div><div class="kpi-value text-primary" id="cit-kpi-new">&mdash;</div></div></div>
        <div class="col-6 col-md-3"><div class="kpi-tile kpi-amber"><div class="kpi-label">Active Cases</div><div class="kpi-value text-warning" id="cit-kpi-active">&mdash;</div></div></div>
        <div class="col-6 col-md-3"><div class="kpi-tile kpi-green"><div class="kpi-label">Completed / Resolved</div><div class="kpi-value text-success" id="cit-kpi-completed">&mdash;</div></div></div>
    </div>

    <div class="row g-4">
        <!-- Citizen Requests List -->
        <div class="col-lg-8">
            <div class="fg-card">
                <div class="fg-card-header d-flex justify-content-between align-items-center">
                    <span class="fw-bold" style="color:var(--fg-navy-primary);"><i class="bi bi-journal-text text-primary me-2"></i>Submitted Requests &amp; Assigned Officer</span>
                    <span class="small text-secondary">Auto-syncs every 10s</span>
                </div>
                <div class="table-responsive">
                    <table class="table-fg mb-0 align-middle">
                        <thead>
                            <tr>
                                <th>Request ID</th>
                                <th>Request Title &amp; Category</th>
                                <th>Current Status</th>
                                <th>Assigned Officer Details</th>
                                <th class="text-end">Track</th>
                            </tr>
                        </thead>
                        <tbody id="cit-requests-tbody">
                            <tr><td colspan="5" class="text-center py-4 text-secondary">Loading your submitted requests...</td></tr>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>

        <!-- Citizen Notifications -->
        <div class="col-lg-4">
            <div class="fg-card h-100">
                <div class="fg-card-header d-flex justify-content-between align-items-center">
                    <span class="fw-bold" style="color:var(--fg-navy-primary);">
                        <i class="bi bi-bell-fill text-primary me-2"></i>Live Notifications
                        <span class="badge bg-danger ms-1 d-none" id="cit-notif-badge">0</span>
                    </span>
                    <button type="button" class="btn btn-sm btn-outline-secondary py-0 px-2" onclick="citizenApp.markAllNotificationsRead()">Mark All Read</button>
                </div>
                <div class="fg-card-body p-3 fg-scrollable" data-lenis-prevent id="cit-notifications-list" style="max-height:500px; overflow-y:auto;">
                    <div class="text-secondary small">Loading notifications...</div>
                </div>
            </div>
        </div>
    </div>
</div>

<!-- Citizen Request Detail & Timeline Modal -->
<div class="modal fade" id="modal-citizen-detail" tabindex="-1" aria-hidden="true">
    <div class="modal-dialog modal-lg modal-dialog-scrollable">
        <div class="modal-content modal-content-fg">
            <div class="modal-header modal-header-fg">
                <div>
                    <span class="badge badge-status-neutral font-monospace me-2" id="cit-det-ref"></span>
                    <span id="cit-det-status"></span>
                    <h5 class="modal-title fw-bold mb-0 mt-1" id="cit-det-title"></h5>
                </div>
                <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
            </div>
            <div class="modal-body p-4" id="cit-det-body"></div>
            <div class="modal-footer modal-footer-fg">
                <button type="button" class="btn btn-sm btn-outline-secondary" data-bs-dismiss="modal">Close</button>
            </div>
        </div>
    </div>
</div>

<script>
const citizenApp = {
    getCsrf() {
        return document.getElementById('citizen-csrf-token')?.value || '';
    },
    esc(str) {
        if (str === null || str === undefined) return '';
        return String(str).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#039;');
    },
    async init() {
        await this.refreshAll();
        setInterval(() => this.refreshAll(), 10000);
    },
    async refreshAll() {
        await Promise.all([this.loadRequests(), this.loadNotifications()]);
    },
    async loadRequests() {
        const tbody = document.getElementById('cit-requests-tbody');
        if (!tbody) return;
        const res = await fetch('api/citizen_requests.php?action=list');
        const data = await res.json();
        if (!data.success) return;

        const m = data.metrics || {};
        document.getElementById('cit-kpi-total').textContent = m.total_requests ?? 0;
        document.getElementById('cit-kpi-new').textContent = m.new_requests ?? 0;
        document.getElementById('cit-kpi-active').textContent = m.active_requests ?? 0;
        document.getElementById('cit-kpi-completed').textContent = m.completed_requests ?? 0;

        tbody.innerHTML = (data.data || []).map(r => {
            const officerCard = r.officer_name
                ? `<div class="fw-semibold small text-primary">${this.esc(r.officer_name)} <span class="text-muted font-monospace">(${this.esc(r.officer_code)})</span></div>
                   <div class="text-secondary" style="font-size:0.75rem;">${this.esc(r.officer_designation)} &bull; ${this.esc(r.officer_department)}</div>
                   <div class="text-muted" style="font-size:0.72rem;">Area: ${this.esc(r.officer_service_area)} &bull; Status: <span class="text-uppercase">${this.esc(r.assignment_status || 'assigned')}</span></div>`
                : `<span class="badge bg-warning-subtle text-dark border border-warning-subtle">Awaiting Admin Assignment</span>`;

            return `
                <tr>
                    <td class="font-monospace fw-bold text-primary small">${this.esc(r.reference_id)}</td>
                    <td>
                        <div class="fw-semibold small">${this.esc(r.title)}</div>
                        <div class="text-secondary" style="font-size:0.75rem;">${this.esc(r.category_label)} &bull; ${this.esc(r.location || 'India')}</div>
                        <div class="text-muted" style="font-size:0.72rem;">Submitted: ${this.esc(r.created_at)}</div>
                    </td>
                    <td>${App.getStatusBadge(r.status)}</td>
                    <td>${officerCard}</td>
                    <td class="text-end">
                        <button type="button" class="btn btn-sm btn-outline-primary py-0 px-2" onclick="citizenApp.openDetail(${r.id})">
                            <i class="bi bi-clock-history me-1"></i>View Progress
                        </button>
                    </td>
                </tr>
            `;
        }).join('') || `
            <tr>
                <td colspan="5" class="text-center py-5 text-secondary">
                    You have not submitted any requests yet.
                    <a href="index.php#report-section" class="fw-semibold ms-1">Submit your first request &rarr;</a>
                </td>
            </tr>
        `;
    },
    async loadNotifications() {
        const res = await fetch('api/notifications.php?limit=20');
        const data = await res.json();
        if (!data.success) return;
        const badge = document.getElementById('cit-notif-badge');
        if (badge) {
            badge.textContent = data.unread_count;
            badge.classList.toggle('d-none', !data.unread_count);
        }
        document.getElementById('cit-notifications-list').innerHTML = (data.data || []).map(n => `
            <div class="p-2 mb-2 rounded border small ${n.is_read == 0 ? 'bg-primary-subtle border-primary-subtle' : 'bg-light'}">
                <div class="d-flex justify-content-between">
                    <span class="fw-bold">${this.esc(n.title)}</span>
                    <span class="text-muted" style="font-size:0.72rem;">${this.esc(n.created_at)}</span>
                </div>
                <div class="text-secondary mt-1">${this.esc(n.message)}</div>
                ${n.is_read == 0 ? `<div class="text-end mt-1"><button type="button" class="btn btn-link btn-sm p-0" onclick="citizenApp.markRead(${n.id})">Mark read</button></div>` : ''}
            </div>
        `).join('') || '<div class="text-secondary small">No notifications yet.</div>';
    },
    async markRead(id) {
        await fetch('api/notifications.php', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': this.getCsrf() },
            body: JSON.stringify({ action: 'mark_read', notification_id: id })
        });
        await this.loadNotifications();
    },
    async markAllNotificationsRead() {
        await fetch('api/notifications.php', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': this.getCsrf() },
            body: JSON.stringify({ action: 'mark_all_read' })
        });
        await this.loadNotifications();
    },
    async openDetail(requestId) {
        const res = await fetch(`api/citizen_requests.php?action=detail&id=${requestId}`);
        const data = await res.json();
        if (!data.success) {
            alert(data.error || 'Could not load request details.');
            return;
        }
        const r = data.request;
        document.getElementById('cit-det-ref').textContent = r.reference_id;
        document.getElementById('cit-det-status').innerHTML = App.getStatusBadge(r.status);
        document.getElementById('cit-det-title').textContent = r.title;

        const officerSection = r.officer_name
            ? `<div class="p-3 rounded border mb-3" style="background-color:#F0FDF4; border-color:#BBF7D0 !important;">
                <div class="fw-bold small text-success mb-1"><i class="bi bi-person-badge-fill me-1"></i>Assigned Officer</div>
                <div class="row g-2 small">
                    <div class="col-md-4"><strong>Name:</strong> ${this.esc(r.officer_name)} (${this.esc(r.officer_code)})</div>
                    <div class="col-md-4"><strong>Designation:</strong> ${this.esc(r.officer_designation)}</div>
                    <div class="col-md-4"><strong>Department:</strong> ${this.esc(r.officer_department)}</div>
                    <div class="col-md-4"><strong>Service Area:</strong> ${this.esc(r.officer_service_area)}</div>
                    <div class="col-md-4"><strong>Assigned Date:</strong> ${this.esc(r.assigned_at)}</div>
                    <div class="col-md-4"><strong>Officer Stage:</strong> <span class="text-uppercase fw-semibold">${this.esc(r.assignment_status || 'assigned')}</span></div>
                </div>
               </div>`
            : `<div class="alert alert-warning small py-2 mb-3"><i class="bi bi-hourglass-split me-1"></i>No officer assigned yet. An administrator is reviewing your request.</div>`;

        const resolutionSection = r.resolution_report
            ? `<div class="alert alert-success small mb-3">
                <div class="fw-bold mb-1"><i class="bi bi-check-circle-fill me-1"></i>Final Resolution Report</div>
                <div>${this.esc(r.resolution_report)}</div>
                ${r.evidence_attachment ? `<div class="mt-2"><a href="${this.esc(r.evidence_attachment)}" target="_blank" class="fw-semibold"><i class="bi bi-paperclip me-1"></i>Download Supporting Document</a></div>` : ''}
               </div>`
            : '';

        const histHtml = (data.status_history || []).map(h => `
            <li class="mb-2 border-bottom pb-2">
                <div class="fw-semibold">${this.esc(h.new_status)} <span class="text-muted fw-normal">&bull; Updated by ${this.esc(h.updated_by_name)} (${this.esc(h.updated_by_role)})</span></div>
                <div class="text-secondary">${this.esc(h.remarks)}</div>
                ${h.attachment_path ? `<a href="${this.esc(h.attachment_path)}" target="_blank" class="small"><i class="bi bi-paperclip me-1"></i>Supporting Attachment</a>` : ''}
                <div class="text-muted" style="font-size:0.72rem;">${this.esc(h.created_at)}</div>
            </li>
        `).join('') || '<li class="text-secondary">No updates yet.</li>';

        document.getElementById('cit-det-body').innerHTML = `
            ${officerSection}
            ${resolutionSection}
            <div class="p-3 rounded border bg-light small mb-3">
                <div class="row g-2 mb-2">
                    <div class="col-md-4"><strong>Category:</strong> ${this.esc(r.category_label)}</div>
                    <div class="col-md-4"><strong>Location:</strong> ${this.esc(r.location || 'India')}</div>
                    <div class="col-md-4"><strong>Priority:</strong> ${this.esc(r.severity)}</div>
                </div>
                <div>${this.esc(r.description)}</div>
            </div>
            <h6 class="fw-bold small text-uppercase text-secondary">Chronological Status History</h6>
            <ul class="list-unstyled small mb-0">${histHtml}</ul>
        `;
        bootstrap.Modal.getOrCreateInstance(document.getElementById('modal-citizen-detail')).show();
    }
};

document.addEventListener('DOMContentLoaded', () => citizenApp.init());
</script>

<?php include __DIR__ . '/includes/footer.php'; ?>
