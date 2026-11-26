<?php
/**
 * FraudGuard - Module 9: Detection History & Incident Escalation
 * - Filter by detection type, risk level, search query
 * - Open detailed investigation report modal
 * - Delete eligible own scans
 * - "REPORT THIS SUSPICIOUS ACTIVITY" button transfers scan info to index.php#report-section
 */
require_once __DIR__ . '/includes/engine/autoload.php';
include __DIR__ . '/includes/header.php';
include __DIR__ . '/includes/detection_nav.php';

$initType = trim((string)($_GET['type'] ?? 'all'));
$initScan = trim((string)($_GET['scan_ref'] ?? ''));
?>

<div class="container-fluid px-lg-4 py-4">
    <div class="fg-page-banner d-flex flex-wrap justify-content-between align-items-center gap-3">
        <div class="position-relative" style="z-index: 2;">
            <span class="badge bg-white bg-opacity-10 text-info border border-white border-opacity-25 mb-1">Module 9 &bull; Audit &amp; Escalation</span>
            <h1 class="h3 fw-bold mb-1">Detection Scan History</h1>
            <p class="small mb-0">
                Review past threat detection investigations, inspect detailed evidence reports, or escalate suspicious findings into an official FraudGuard incident docket.
            </p>
        </div>
        <a href="fraud-detection.php" class="btn-fg-primary btn-sm py-1 px-3 position-relative" style="z-index: 2;">
            <i class="bi bi-plus-circle me-1"></i>New Detection Scan
        </a>
    </div>

    <!-- Filters -->
    <div class="fg-card mb-4">
        <div class="fg-card-header">
            <div class="row g-2 align-items-center">
                <div class="col-md-4">
                    <div class="input-group input-group-sm">
                        <span class="input-group-text bg-white border"><i class="bi bi-search text-secondary"></i></span>
                        <input type="text" id="dh-search" class="form-control form-control-fg form-control-sm" placeholder="Search scan ref, domain, UPI, phone...">
                    </div>
                </div>
                <div class="col-sm-6 col-md-3">
                    <select id="dh-type" class="form-select form-select-fg form-select-sm">
                        <option value="all">All Detection Modules</option>
                        <?php foreach (DETECTION_TYPES as $k => $meta): ?>
                            <option value="<?= e($k) ?>" <?= $initType === $k ? 'selected' : '' ?>><?= e($meta['label']) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="col-sm-6 col-md-3">
                    <select id="dh-risk" class="form-select form-select-fg form-select-sm">
                        <option value="all">All Risk Levels</option>
                        <option value="Critical">Critical Risk (80–100)</option>
                        <option value="High">High Risk (60–79)</option>
                        <option value="Medium">Medium Risk (30–59)</option>
                        <option value="Low">Low Risk (0–29)</option>
                        <option value="Inconclusive">Inconclusive</option>
                    </select>
                </div>
                <div class="col-md-2 text-md-end">
                    <span id="dh-total-badge" class="badge badge-status-neutral py-2 px-3 small">0 Records</span>
                </div>
            </div>
        </div>

        <div class="table-responsive">
            <table class="table-fg">
                <thead>
                    <tr>
                        <th style="width: 150px;">Scan Ref</th>
                        <th style="width: 170px;">Module</th>
                        <th>Submitted Input</th>
                        <th style="width: 130px;">Risk Level</th>
                        <th style="width: 110px;">Score</th>
                        <th style="width: 150px;">SOC Docket</th>
                        <th style="width: 130px;" class="text-end">Actions</th>
                    </tr>
                </thead>
                <tbody id="dh-table-body">
                    <tr><td colspan="7" class="text-center py-4 text-secondary">Loading detection history...</td></tr>
                </tbody>
            </table>
        </div>
    </div>
</div>

<!-- Investigation Detail Modal -->
<div class="modal fade" id="modal-dh-detail" tabindex="-1" aria-hidden="true">
    <div class="modal-dialog modal-lg modal-dialog-scrollable">
        <div class="modal-content modal-content-fg">
            <div class="modal-header modal-header-fg">
                <div>
                    <span id="dh-modal-ref" class="badge badge-status-neutral font-monospace me-2"></span>
                    <span id="dh-modal-risk"></span>
                    <h5 class="modal-title fw-bold mt-1 mb-0" style="color: var(--fg-navy-primary);" id="dh-modal-title">Investigation Report</h5>
                </div>
                <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
            </div>
            <div class="modal-body p-4" id="dh-modal-body"></div>
            <div class="modal-footer modal-footer-fg justify-content-between">
                <a id="dh-modal-report-btn" href="#" class="btn btn-sm btn-danger fw-semibold">
                    <i class="bi bi-flag-fill me-1"></i>REPORT THIS SUSPICIOUS ACTIVITY
                </a>
                <button type="button" class="btn btn-sm btn-outline-secondary" data-bs-dismiss="modal">Close</button>
            </div>
        </div>
    </div>
</div>

<script>
const DetectionHistory = {
    typeLabels: <?= json_encode(array_map(fn($m) => $m['label'], DETECTION_TYPES)) ?>,

    init() {
        document.getElementById('dh-search')?.addEventListener('input', () => this.load());
        document.getElementById('dh-type')?.addEventListener('change', () => this.load());
        document.getElementById('dh-risk')?.addEventListener('change', () => this.load());
        this.load();
        const initScan = <?= json_encode($initScan) ?>;
        if (initScan) {
            this.openDetail(initScan);
        }
    },

    async load() {
        const search = document.getElementById('dh-search')?.value.trim() || '';
        const type = document.getElementById('dh-type')?.value || 'all';
        const risk = document.getElementById('dh-risk')?.value || 'all';
        const params = new URLSearchParams({ search, type, risk_level: risk, limit: 50 });

        try {
            const resp = await fetch(`api/detection_history.php?${params.toString()}`);
            const res = await resp.json();
            const tbody = document.getElementById('dh-table-body');
            if (!res.success) {
                tbody.innerHTML = `<tr><td colspan="7" class="text-center py-4 text-danger">${App.escapeHtml(res.error)}</td></tr>`;
                return;
            }
            document.getElementById('dh-total-badge').textContent = `${res.total} Record(s)`;
            if (!res.data.length) {
                tbody.innerHTML = `<tr><td colspan="7" class="text-center py-5 text-secondary">No detection scans match your filters yet.</td></tr>`;
                return;
            }

            tbody.innerHTML = res.data.map(row => {
                const modLbl = this.typeLabels[row.detection_type] || row.detection_type;
                const linked = row.linked_incident_ref
                    ? `<a href="track.php?ref=${encodeURIComponent(row.linked_incident_ref)}" class="badge badge-status-resolved text-decoration-none font-monospace">${App.escapeHtml(row.linked_incident_ref)}</a>`
                    : `<a href="index.php?from_detection=${encodeURIComponent(row.scan_ref)}#report-section" class="btn btn-sm btn-outline-danger py-0 px-2" style="font-size:0.74rem;"><i class="bi bi-flag me-1"></i>Report</a>`;

                return `
                    <tr>
                        <td>
                            <span class="font-monospace fw-bold" style="color: var(--fg-navy-primary); font-size:0.85rem;">${App.escapeHtml(row.scan_ref)}</span>
                            <div class="text-secondary" style="font-size:0.74rem;">${App.escapeHtml(row.created_at)}</div>
                        </td>
                        <td><span class="badge badge-status-neutral">${App.escapeHtml(modLbl)}</span></td>
                        <td>
                            <div class="fw-semibold text-truncate" style="max-width: 310px;" title="${App.escapeHtml(row.input_summary)}">${App.escapeHtml(row.input_summary)}</div>
                            <div class="small text-secondary text-truncate" style="max-width: 310px;">${App.escapeHtml(row.summary_text || '')}</div>
                        </td>
                        <td>${App.getRiskLevelBadge(row.risk_level)}</td>
                        <td>${App.getRiskMeter(row.risk_score)}</td>
                        <td>${linked}</td>
                        <td class="text-end">
                            <button type="button" class="btn btn-sm btn-outline-secondary py-0 px-2 me-1" onclick="DetectionHistory.openDetail('${App.escapeHtml(row.scan_ref)}')" title="Open Report">
                                <i class="bi bi-eye"></i>
                            </button>
                            <button type="button" class="btn btn-sm btn-outline-danger py-0 px-2" onclick="DetectionHistory.remove('${App.escapeHtml(row.scan_ref)}')" title="Delete Record">
                                <i class="bi bi-trash"></i>
                            </button>
                        </td>
                    </tr>
                `;
            }).join('');
        } catch (err) {
            console.error(err);
        }
    },

    async openDetail(scanRef) {
        try {
            const resp = await fetch(`api/detection_history.php?scan_ref=${encodeURIComponent(scanRef)}`);
            const res = await resp.json();
            if (!res.success) {
                alert(res.error || 'Could not load scan report.');
                return;
            }
            const d = res.data;
            document.getElementById('dh-modal-ref').textContent = d.scan_ref;
            document.getElementById('dh-modal-risk').innerHTML = App.getRiskLevelBadge(d.risk_level);
            document.getElementById('dh-modal-title').textContent = d.input_summary;

            const repBtn = document.getElementById('dh-modal-report-btn');
            if (d.linked_incident_ref) {
                repBtn.href = `track.php?ref=${encodeURIComponent(d.linked_incident_ref)}`;
                repBtn.className = 'btn btn-sm btn-success fw-semibold';
                repBtn.innerHTML = `<i class="bi bi-check-circle me-1"></i>Already Linked to ${App.escapeHtml(d.linked_incident_ref)}`;
            } else {
                repBtn.href = `index.php?from_detection=${encodeURIComponent(d.scan_ref)}#report-section`;
                repBtn.className = 'btn btn-sm btn-danger fw-semibold';
                repBtn.innerHTML = `<i class="bi bi-flag-fill me-1"></i>REPORT THIS SUSPICIOUS ACTIVITY`;
            }

            const evRows = (d.evidence_rows || []).map(ev => `
                <div class="p-2 rounded border bg-light mb-2 small">
                    <div class="d-flex justify-content-between align-items-center mb-1">
                        <strong>${App.escapeHtml(ev.title)}</strong>
                        <span class="badge bg-secondary">${App.escapeHtml(ev.severity)} (+${ev.weight})</span>
                    </div>
                    <div class="text-secondary">${App.escapeHtml(ev.detail)}</div>
                </div>
            `).join('');

            document.getElementById('dh-modal-body').innerHTML = `
                <div class="p-3 rounded border mb-3" style="background-color:#F8FAFB;">
                    <div class="small text-secondary mb-1">Summary</div>
                    <div class="fw-semibold mb-2">${App.escapeHtml(d.summary_text || '')}</div>
                    <div class="small"><strong>Risk Score:</strong> ${d.risk_score}/100 (${App.escapeHtml(d.risk_level)}) &bull; <strong>External Status:</strong> ${App.escapeHtml(d.external_status || 'N/A')}</div>
                </div>
                <h6 class="fw-bold small text-uppercase mb-2">Evidence Breakdown</h6>
                ${evRows || '<p class="small text-secondary">No detailed evidence rows stored.</p>'}
                <div class="p-3 rounded border bg-white small mt-3">
                    <strong>Recommended Action:</strong> ${App.escapeHtml(d.recommended_action || '')}
                </div>
            `;

            new bootstrap.Modal(document.getElementById('modal-dh-detail')).show();
        } catch (err) {
            alert('Error loading report.');
        }
    },

    async remove(scanRef) {
        if (!confirm(`Delete scan record ${scanRef}?`)) return;
        try {
            const resp = await fetch(`api/detection_history.php`, {
                method: 'DELETE',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRF-Token': App.csrfToken()
                },
                body: JSON.stringify({ scan_ref: scanRef })
            });
            const res = await resp.json();
            if (res.success) {
                this.load();
            } else {
                alert(res.error || 'Could not delete record.');
            }
        } catch (err) {
            alert('Delete request failed.');
        }
    }
};

document.addEventListener('DOMContentLoaded', () => DetectionHistory.init());
</script>

<?php include __DIR__ . '/includes/footer.php'; ?>
