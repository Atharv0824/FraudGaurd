<?php
/**
 * FraudGuard - Assigned Officer Workspace
 * Restricted strictly to authenticated 'officer' accounts.
 */
require_once __DIR__ . '/config/database.php';
require_once __DIR__ . '/config/constants.php';
require_once __DIR__ . '/auth/auth.php';
require_once __DIR__ . '/includes/security.php';
require_once __DIR__ . '/includes/WorkflowService.php';

$user = requireRole(['officer'], 'login.php');
$wf = new WorkflowService();
$officer = $wf->getOfficerByUserId((int)$user['id']);
$csrfToken = fg_csrf_token();

include __DIR__ . '/includes/header.php';
?>

<div class="container-fluid px-lg-4 py-3">
    <!-- Officer Command Banner -->
    <div class="fg-page-banner d-flex flex-wrap align-items-center justify-content-between gap-3">
        <div class="position-relative" style="z-index:2;">
            <div class="d-flex align-items-center gap-2 mb-1 flex-wrap">
                <span class="badge bg-info bg-opacity-25 text-info border border-info border-opacity-25 font-monospace">
                    <?= htmlspecialchars($officer['officer_code'] ?? 'OFFICER') ?>
                </span>
                <span class="badge bg-white bg-opacity-10 text-white border border-white border-opacity-25">
                    <?= htmlspecialchars($officer['department'] ?? 'Cyber Crime Division') ?>
                </span>
                <span class="small text-light opacity-75">
                    <i class="bi bi-geo-alt me-1"></i><?= htmlspecialchars($officer['service_area'] ?? 'India') ?>
                </span>
            </div>
            <h2 class="h3 fw-bold mb-0">Officer Investigation Workspace</h2>
            <div class="small mt-1" style="color: #B4C6D4;">
                <i class="bi bi-person-badge me-1 text-info"></i>
                <?= htmlspecialchars($user['name']) ?> &bull; <?= htmlspecialchars($officer['designation'] ?? 'Investigating Officer') ?>
            </div>
        </div>

        <div class="d-flex align-items-center gap-2 flex-wrap position-relative" style="z-index:2;">
            <label for="officer-availability-select" class="small text-light fw-semibold mb-0">Duty Status:</label>
            <select id="officer-availability-select" class="form-select form-select-sm" style="width:140px;" onchange="officerApp.setAvailability(this.value)">
                <option value="available" <?= ($officer['availability'] ?? 'available') === 'available' ? 'selected' : '' ?>>Available</option>
                <option value="busy" <?= ($officer['availability'] ?? '') === 'busy' ? 'selected' : '' ?>>Busy</option>
                <option value="unavailable" <?= ($officer['availability'] ?? '') === 'unavailable' ? 'selected' : '' ?>>Unavailable</option>
            </select>
            <button type="button" class="btn btn-sm btn-outline-light" onclick="officerApp.refreshAll()">
                <i class="bi bi-arrow-clockwise me-1"></i>Refresh
            </button>
        </div>
    </div>

    <input type="hidden" id="officer-csrf-token" value="<?= htmlspecialchars($csrfToken) ?>">

    <?php if (!$officer): ?>
        <div class="alert alert-danger">No officer profile record was found for this account. Please contact an administrator.</div>
    <?php else: ?>

    <!-- Officer Metrics -->
    <div class="row g-3 mb-4">
        <div class="col-6 col-md-4 col-xl-2"><div class="kpi-tile kpi-navy"><div class="kpi-label">Assigned Cases</div><div class="kpi-value" id="off-kpi-total">&mdash;</div></div></div>
        <div class="col-6 col-md-4 col-xl-2"><div class="kpi-tile kpi-danger"><div class="kpi-label">Awaiting Accept</div><div class="kpi-value text-danger" id="off-kpi-awaiting">&mdash;</div></div></div>
        <div class="col-6 col-md-4 col-xl-2"><div class="kpi-tile kpi-amber"><div class="kpi-label">In Progress</div><div class="kpi-value text-warning" id="off-kpi-progress">&mdash;</div></div></div>
        <div class="col-6 col-md-4 col-xl-2"><div class="kpi-tile kpi-amber"><div class="kpi-label">Pending Review</div><div class="kpi-value text-warning" id="off-kpi-pending">&mdash;</div></div></div>
        <div class="col-6 col-md-4 col-xl-2"><div class="kpi-tile kpi-green"><div class="kpi-label">Completed</div><div class="kpi-value text-success" id="off-kpi-completed">&mdash;</div></div></div>
        <div class="col-6 col-md-4 col-xl-2"><div class="kpi-tile kpi-danger"><div class="kpi-label">Overdue SLA</div><div class="kpi-value text-danger" id="off-kpi-overdue">&mdash;</div></div></div>
    </div>

    <div class="row g-4">
        <!-- Assigned Cases & All SOC Cases Tabs -->
        <div class="col-lg-8">
            <ul class="nav nav-pills mb-3 gap-2" role="tablist">
                <li class="nav-item" role="presentation">
                    <button class="nav-link active fw-semibold" id="tab-off-assigned" data-bs-toggle="pill" data-bs-target="#pane-off-assigned" type="button" role="tab">
                        <i class="bi bi-folder2-open me-1"></i>My Assigned Cases
                    </button>
                </li>
                <li class="nav-item" role="presentation">
                    <button class="nav-link fw-semibold" id="tab-off-all" data-bs-toggle="pill" data-bs-target="#pane-off-all" type="button" role="tab">
                        <i class="bi bi-grid-3x3-gap me-1"></i>All SOC Cases (Overview)
                    </button>
                </li>
            </ul>

            <div class="tab-content">
                <div class="tab-pane fade show active" id="pane-off-assigned" role="tabpanel">
                    <div class="fg-card">
                        <div class="fg-card-header d-flex flex-wrap justify-content-between align-items-center gap-2">
                            <span class="fw-bold" style="color:var(--fg-navy-primary);"><i class="bi bi-folder2-open text-primary me-2"></i>My Assigned Citizen Requests</span>
                            <select id="off-status-filter" class="form-select form-select-fg form-select-sm" style="width:170px;" onchange="officerApp.loadRequests()">
                                <option value="all">All Assigned</option>
                                <?php foreach (INCIDENT_STATUSES as $st => $meta): ?>
                                    <option value="<?= htmlspecialchars($st) ?>"><?= htmlspecialchars($st) ?></option>
                                <?php endforeach; ?>
                            </select>
                        </div>
                        <div class="table-responsive">
                            <table class="table-fg mb-0 align-middle">
                                <thead>
                                    <tr>
                                        <th>Request ID</th>
                                        <th>Title &amp; Citizen</th>
                                        <th>Location &amp; Priority</th>
                                        <th>Assignment &amp; Status</th>
                                        <th class="text-end">Actions</th>
                                    </tr>
                                </thead>
                                <tbody id="off-requests-tbody">
                                    <tr><td colspan="5" class="text-center py-4 text-secondary">Loading your assigned cases...</td></tr>
                                </tbody>
                            </table>
                        </div>
                    </div>
                </div>

                <div class="tab-pane fade" id="pane-off-all" role="tabpanel">
                    <div class="fg-card">
                        <div class="fg-card-header d-flex flex-wrap justify-content-between align-items-center gap-2">
                            <span class="fw-bold" style="color:var(--fg-navy-primary);"><i class="bi bi-list-ul text-primary me-2"></i>All Cases Across SOC (Admin-Assigned &amp; Unassigned)</span>
                            <select id="off-all-status-filter" class="form-select form-select-fg form-select-sm" style="width:170px;" onchange="officerApp.loadAllCases()">
                                <option value="all">All Statuses</option>
                                <?php foreach (INCIDENT_STATUSES as $st => $meta): ?>
                                    <option value="<?= htmlspecialchars($st) ?>"><?= htmlspecialchars($st) ?></option>
                                <?php endforeach; ?>
                            </select>
                        </div>
                        <div class="table-responsive">
                            <table class="table-fg mb-0 align-middle">
                                <thead>
                                    <tr>
                                        <th>Case ID</th>
                                        <th>Title &amp; Category</th>
                                        <th>Severity</th>
                                        <th>Status</th>
                                        <th>Assigned Investigator</th>
                                    </tr>
                                </thead>
                                <tbody id="off-all-cases-tbody">
                                    <tr><td colspan="5" class="text-center py-4 text-secondary">Loading all SOC cases...</td></tr>
                                </tbody>
                            </table>
                        </div>
                    </div>
                </div>
            </div>
        </div>

        <!-- Officer Notifications Panel -->
        <div class="col-lg-4">
            <div class="fg-card h-100">
                <div class="fg-card-header d-flex justify-content-between align-items-center">
                    <span class="fw-bold" style="color:var(--fg-navy-primary);">
                        <i class="bi bi-bell-fill text-primary me-2"></i>Assignment Notifications
                        <span class="badge bg-danger ms-1 d-none" id="off-notif-badge">0</span>
                    </span>
                    <button type="button" class="btn btn-sm btn-outline-secondary py-0 px-2" onclick="officerApp.markAllNotificationsRead()">Mark All Read</button>
                </div>
                <div class="fg-card-body p-3 fg-scrollable" data-lenis-prevent id="off-notifications-list" style="max-height:520px; overflow-y:auto;">
                    <div class="text-secondary small">Loading notifications...</div>
                </div>
            </div>
        </div>
    </div>
    <?php endif; ?>
</div>

<!-- Officer Request Detail Modal -->
<div class="modal fade" id="modal-officer-detail" tabindex="-1" aria-hidden="true">
    <div class="modal-dialog modal-lg modal-dialog-scrollable">
        <div class="modal-content modal-content-fg">
            <div class="modal-header modal-header-fg">
                <div>
                    <span class="badge badge-status-neutral font-monospace me-2" id="off-det-ref"></span>
                    <span id="off-det-status"></span>
                    <h5 class="modal-title fw-bold mb-0 mt-1" id="off-det-title"></h5>
                </div>
                <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
            </div>
            <div class="modal-body p-4" id="off-det-body"></div>
            <div class="modal-footer modal-footer-fg">
                <button type="button" class="btn btn-sm btn-outline-secondary" data-bs-dismiss="modal">Close</button>
            </div>
        </div>
    </div>
</div>

<!-- Officer Progress / Completion Modal -->
<div class="modal fade" id="modal-officer-action" tabindex="-1" aria-hidden="true">
    <div class="modal-dialog">
        <div class="modal-content modal-content-fg">
            <form id="form-officer-action" enctype="multipart/form-data">
                <div class="modal-header modal-header-fg">
                    <div>
                        <span class="badge badge-status-investigating font-monospace me-2" id="act-ref-badge"></span>
                        <h5 class="modal-title fw-bold mb-0 mt-1" id="act-req-title">Update Request Progress</h5>
                    </div>
                    <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
                </div>
                <div class="modal-body p-4">
                    <input type="hidden" id="act-request-id" name="request_id" value="">

                    <div class="mb-3">
                        <label for="act-type" class="form-label-fg">Workflow Action</label>
                        <select id="act-type" name="action" class="form-select form-select-fg" onchange="officerApp.onActionTypeChange()">
                            <option value="update">Update Investigation Progress</option>
                            <option value="complete">Complete &amp; Close Request</option>
                        </select>
                    </div>

                    <div class="mb-3">
                        <label for="act-new-status" class="form-label-fg">Target Status</label>
                        <select id="act-new-status" name="new_status" class="form-select form-select-fg">
                            <option value="Under Investigation">Under Investigation</option>
                            <option value="Pending Action">Pending Action</option>
                            <option value="Escalated">Escalated</option>
                        </select>
                    </div>

                    <div class="mb-3">
                        <label for="act-remarks" class="form-label-fg">Investigation Notes / Field Remarks <span class="text-danger">*</span></label>
                        <textarea id="act-remarks" name="remarks" class="form-control form-control-fg" rows="3" required placeholder="Document citizen contact, bank lien verification, or interim investigation progress..."></textarea>
                    </div>

                    <div class="mb-3 d-none" id="act-resolution-group">
                        <label for="act-resolution-report" class="form-label-fg">Final Resolution Report <span class="text-danger">*</span></label>
                        <textarea id="act-resolution-report" name="resolution_report" class="form-control form-control-fg" rows="3" placeholder="Provide final findings, action taken, and resolution summary for citizen and admin..."></textarea>
                    </div>

                    <div class="mb-2">
                        <label for="act-attachment" class="form-label-fg">Supporting Evidence Attachment (Optional: jpg, png, pdf, txt &le; 5MB)</label>
                        <input type="file" id="act-attachment" name="attachment" class="form-control form-control-fg form-control-sm" accept=".jpg,.jpeg,.png,.pdf,.txt">
                    </div>
                </div>
                <div class="modal-footer modal-footer-fg">
                    <button type="button" class="btn btn-sm btn-outline-secondary" data-bs-dismiss="modal">Cancel</button>
                    <button type="submit" id="btn-submit-officer-action" class="btn-fg-primary btn-sm px-4 py-1">Submit Update</button>
                </div>
            </form>
        </div>
    </div>
</div>

<script>
const officerApp = {
    rowsById: {},
    getCsrf() {
        return document.getElementById('officer-csrf-token')?.value || '';
    },
    esc(str) {
        if (str === null || str === undefined) return '';
        return String(str).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#039;');
    },
    async init() {
        await this.refreshAll();
        document.getElementById('form-officer-action')?.addEventListener('submit', (e) => {
            e.preventDefault();
            this.submitActionForm();
        });
        setInterval(() => this.refreshAll(), 10000);
    },
    async refreshAll() {
        await Promise.all([this.loadRequests(), this.loadAllCases(), this.loadNotifications()]);
    },
    async loadAllCases() {
        const tbody = document.getElementById('off-all-cases-tbody');
        if (!tbody) return;
        const status = document.getElementById('off-all-status-filter')?.value || 'all';
        const res = await fetch(`api/officer_requests.php?action=all_cases&status=${encodeURIComponent(status)}`);
        const data = await res.json();
        if (!data.success) return;

        tbody.innerHTML = (data.data || []).map(r => {
            const mine = r.is_assigned_to_me
                ? '<span class="badge bg-success ms-1">Assigned to Me</span>'
                : '';
            const assignee = r.officer_name
                ? `${this.esc(r.officer_name)} (${this.esc(r.officer_code || '')})`
                : (r.assigned_investigator && r.assigned_investigator !== 'Unassigned'
                    ? this.esc(r.assigned_investigator)
                    : '<span class="badge bg-warning-subtle text-dark border">Unassigned (Awaiting Admin)</span>');
            return `
                <tr>
                    <td class="font-monospace fw-bold text-primary small">${this.esc(r.reference_id)}</td>
                    <td>
                        <div class="fw-semibold small">${this.esc(r.title)}</div>
                        <div class="text-secondary" style="font-size:0.74rem;">${this.esc(r.category_label)} &bull; ${this.esc(r.location || 'India')}</div>
                    </td>
                    <td class="small">${App.getSeverityBadge(r.severity)}</td>
                    <td class="small">${App.getStatusBadge(r.status)}</td>
                    <td class="small">${assignee} ${mine}</td>
                </tr>
            `;
        }).join('') || '<tr><td colspan="5" class="text-center py-4 text-secondary">No cases found.</td></tr>';
    },
    async loadRequests() {
        const tbody = document.getElementById('off-requests-tbody');
        if (!tbody) return;
        const status = document.getElementById('off-status-filter')?.value || 'all';
        const res = await fetch(`api/officer_requests.php?action=list&status=${encodeURIComponent(status)}`);
        const data = await res.json();
        if (!data.success) return;

        const m = data.metrics || {};
        document.getElementById('off-kpi-total').textContent = m.assigned_total ?? 0;
        document.getElementById('off-kpi-awaiting').textContent = m.awaiting_acceptance ?? 0;
        document.getElementById('off-kpi-progress').textContent = m.in_progress ?? 0;
        document.getElementById('off-kpi-pending').textContent = m.pending_review ?? 0;
        document.getElementById('off-kpi-completed').textContent = m.completed_total ?? 0;
        document.getElementById('off-kpi-overdue').textContent = m.overdue_count ?? 0;

        this.rowsById = {};
        tbody.innerHTML = (data.data || []).map(r => {
            this.rowsById[r.id] = r;
            const isClosed = r.status === 'Resolved' || r.status === 'False Positive';
            const canAccept = !isClosed && r.assignment_status === 'assigned';
            const overdue = r.is_overdue ? '<span class="badge bg-danger ms-1">OVERDUE</span>' : '';

            return `
                <tr>
                    <td class="font-monospace fw-bold text-primary small">${this.esc(r.reference_id)}</td>
                    <td>
                        <div class="fw-semibold small">${this.esc(r.title)}</div>
                        <div class="text-secondary" style="font-size:0.76rem;">Citizen: ${this.esc(r.reporter_name)} ${r.reporter_phone ? '&bull; ' + this.esc(r.reporter_phone) : ''}</div>
                        ${r.instructions ? `<div class="text-info mt-1" style="font-size:0.75rem;"><i class="bi bi-chat-dots me-1"></i>Admin note: ${this.esc(r.instructions)}</div>` : ''}
                    </td>
                    <td class="small">
                        <div>${this.esc(r.location || 'India')}</div>
                        <div class="mt-1">${App.getSeverityBadge(r.severity)} ${overdue}</div>
                        <div class="text-muted" style="font-size:0.72rem;">Due: ${this.esc(r.due_at || 'N/A')}</div>
                    </td>
                    <td class="small">
                        <div>${App.getStatusBadge(r.status)}</div>
                        <div class="text-muted mt-1" style="font-size:0.74rem;">Assignment: <strong class="text-uppercase">${this.esc(r.assignment_status || 'assigned')}</strong></div>
                    </td>
                    <td class="text-end text-nowrap">
                        ${canAccept ? `<button type="button" class="btn btn-sm btn-success py-0 px-2 me-1" onclick="officerApp.acceptRequest(${r.id})"><i class="bi bi-check-lg me-1"></i>Accept</button>` : ''}
                        ${!isClosed ? `<button type="button" class="btn btn-sm btn-primary py-0 px-2 me-1" onclick="officerApp.openActionModal(${r.id})"><i class="bi bi-pencil-square me-1"></i>Update</button>` : ''}
                        <button type="button" class="btn btn-sm btn-outline-secondary py-0 px-2" onclick="officerApp.openDetailModal(${r.id})"><i class="bi bi-eye"></i></button>
                    </td>
                </tr>
            `;
        }).join('') || '<tr><td colspan="5" class="text-center py-4 text-secondary">No requests are currently assigned to you.</td></tr>';
    },
    async loadNotifications() {
        const res = await fetch('api/notifications.php?limit=20');
        const data = await res.json();
        if (!data.success) return;
        const badge = document.getElementById('off-notif-badge');
        if (badge) {
            badge.textContent = data.unread_count;
            badge.classList.toggle('d-none', !data.unread_count);
        }
        document.getElementById('off-notifications-list').innerHTML = (data.data || []).map(n => `
            <div class="p-2 mb-2 rounded border small ${n.is_read == 0 ? 'bg-primary-subtle border-primary-subtle' : 'bg-light'}">
                <div class="d-flex justify-content-between">
                    <span class="fw-bold">${this.esc(n.title)}</span>
                    <span class="text-muted" style="font-size:0.72rem;">${this.esc(n.created_at)}</span>
                </div>
                <div class="text-secondary mt-1">${this.esc(n.message)}</div>
                ${n.is_read == 0 ? `<div class="text-end mt-1"><button type="button" class="btn btn-link btn-sm p-0" onclick="officerApp.markRead(${n.id})">Mark read</button></div>` : ''}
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
    async setAvailability(availability) {
        const res = await fetch('api/officer_requests.php', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': this.getCsrf() },
            body: JSON.stringify({ action: 'set_availability', availability })
        });
        const data = await res.json();
        if (data.success) {
            App.showToast('DUTY STATUS', `Availability updated to ${availability}.`, 'info');
        } else {
            alert(data.error || 'Could not update availability.');
        }
    },
    async acceptRequest(requestId) {
        const res = await fetch('api/officer_requests.php', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': this.getCsrf() },
            body: JSON.stringify({
                action: 'accept',
                request_id: requestId,
                new_status: 'Under Investigation',
                remarks: 'Officer accepted assignment and started active investigation.'
            })
        });
        const data = await res.json();
        if (data.success) {
            App.showToast('ASSIGNMENT ACCEPTED', data.message, 'info');
            await this.refreshAll();
        } else {
            alert(data.error || 'Failed to accept request.');
        }
    },
    openActionModal(requestId) {
        const r = this.rowsById[requestId];
        if (!r) return;
        document.getElementById('act-request-id').value = r.id;
        document.getElementById('act-ref-badge').textContent = r.reference_id;
        document.getElementById('act-req-title').textContent = r.title;
        document.getElementById('act-type').value = 'update';
        document.getElementById('act-remarks').value = '';
        document.getElementById('act-resolution-report').value = '';
        document.getElementById('act-attachment').value = '';
        this.onActionTypeChange();
        bootstrap.Modal.getOrCreateInstance(document.getElementById('modal-officer-action')).show();
    },
    onActionTypeChange() {
        const type = document.getElementById('act-type').value;
        const statusSel = document.getElementById('act-new-status');
        const resGroup = document.getElementById('act-resolution-group');
        const resInput = document.getElementById('act-resolution-report');
        if (type === 'complete') {
            statusSel.innerHTML = '<option value="Resolved">Resolved / Mitigated</option><option value="False Positive">False Positive / Closed</option>';
            resGroup.classList.remove('d-none');
            resInput.required = true;
        } else {
            statusSel.innerHTML = '<option value="Under Investigation">Under Investigation</option><option value="Pending Action">Pending Action</option><option value="Escalated">Escalated</option>';
            resGroup.classList.add('d-none');
            resInput.required = false;
        }
    },
    async submitActionForm() {
        const form = document.getElementById('form-officer-action');
        const fd = new FormData(form);
        fd.append('csrf_token', this.getCsrf());

        const btn = document.getElementById('btn-submit-officer-action');
        btn.disabled = true;
        try {
            const res = await fetch('api/officer_requests.php', { method: 'POST', body: fd });
            const data = await res.json();
            if (data.success) {
                bootstrap.Modal.getInstance(document.getElementById('modal-officer-action'))?.hide();
                App.showToast('REQUEST UPDATED', data.message, 'info');
                await this.refreshAll();
            } else {
                alert(data.error || 'Failed to update request.');
            }
        } finally {
            btn.disabled = false;
        }
    },
    async openDetailModal(requestId) {
        const res = await fetch(`api/officer_requests.php?action=detail&id=${requestId}`);
        const data = await res.json();
        if (!data.success) {
            alert(data.error || 'Access denied.');
            return;
        }
        const r = data.request;
        document.getElementById('off-det-ref').textContent = r.reference_id;
        document.getElementById('off-det-status').innerHTML = App.getStatusBadge(r.status);
        document.getElementById('off-det-title').textContent = r.title;

        const historyHtml = (data.status_history || []).map(h => `
            <li class="mb-2 border-bottom pb-2">
                <div class="fw-semibold">${this.esc(h.new_status)} <span class="text-muted fw-normal">by ${this.esc(h.updated_by_name)} (${this.esc(h.updated_by_role)})</span></div>
                <div class="text-secondary">${this.esc(h.remarks)}</div>
                ${h.attachment_path ? `<a href="${this.esc(h.attachment_path)}" target="_blank" class="small"><i class="bi bi-paperclip me-1"></i>View Attachment</a>` : ''}
                <div class="text-muted" style="font-size:0.72rem;">${this.esc(h.created_at)}</div>
            </li>
        `).join('') || '<li class="text-secondary">No history entries yet.</li>';

        document.getElementById('off-det-body').innerHTML = `
            <div class="row g-3 mb-3 small">
                <div class="col-md-4"><strong>Citizen:</strong> ${this.esc(r.reporter_name)}</div>
                <div class="col-md-4"><strong>Contact Email:</strong> ${this.esc(r.reporter_email || 'Protected / N/A')}</div>
                <div class="col-md-4"><strong>Phone:</strong> ${this.esc(r.reporter_phone || 'Protected / N/A')}</div>
                <div class="col-md-4"><strong>Location:</strong> ${this.esc(r.location || 'India')}</div>
                <div class="col-md-4"><strong>Assigned On:</strong> ${this.esc(r.assigned_at || 'N/A')}</div>
                <div class="col-md-4"><strong>Due SLA:</strong> ${this.esc(r.due_at || 'N/A')}</div>
            </div>
            <div class="p-3 rounded border bg-light small mb-3">
                <div class="fw-bold mb-1">Request Description</div>
                <div>${this.esc(r.description)}</div>
                ${r.suspect_details ? `<div class="mt-2 font-monospace text-danger">IOCs: ${this.esc(r.suspect_details)}</div>` : ''}
            </div>
            ${r.instructions ? `<div class="alert alert-info small py-2"><strong>Admin Instructions:</strong> ${this.esc(r.instructions)}</div>` : ''}
            ${r.resolution_report ? `<div class="alert alert-success small py-2"><strong>Final Resolution Report:</strong> ${this.esc(r.resolution_report)}</div>` : ''}
            <h6 class="fw-bold small text-uppercase text-secondary">Status Progress History</h6>
            <ul class="list-unstyled small mb-0">${historyHtml}</ul>
        `;
        bootstrap.Modal.getOrCreateInstance(document.getElementById('modal-officer-detail')).show();
    }
};

document.addEventListener('DOMContentLoaded', () => officerApp.init());
</script>

<?php include __DIR__ . '/includes/footer.php'; ?>
