<?php
/**
 * FraudGuard - Modules 5 & 6: Fraudulent Phone Number & Suspicious UPI ID Checker
 * - Validates & normalizes Indian (+91) / E.164 numbers and UPI VPAs
 * - Checks shared fraud_indicators & indicator_reports database
 * - Allows users to report suspicious numbers or UPI IDs directly (pending admin verification)
 */
require_once __DIR__ . '/includes/engine/autoload.php';
include __DIR__ . '/includes/header.php';
include __DIR__ . '/includes/detection_nav.php';
?>

<div class="container-fluid px-lg-4 py-4">
    <div class="fg-page-banner d-flex flex-wrap justify-content-between align-items-center gap-3">
        <div class="position-relative" style="z-index: 2;">
            <span class="badge bg-white bg-opacity-10 text-info border border-white border-opacity-25 mb-1">Modules 5 &amp; 6 &bull; Indian Financial Identifier Intelligence</span>
            <h1 class="h3 fw-bold mb-1">Phone Number &amp; UPI ID Fraud Checker</h1>
            <p class="small mb-0">
                Verify unknown caller numbers (+91 / international) and UPI VPAs against verified and pending community fraud complaints, or report a suspicious identifier.
            </p>
        </div>
        <div class="d-flex gap-2 position-relative" style="z-index: 2;">
            <button type="button" class="btn btn-sm btn-danger fw-semibold" data-bs-toggle="modal" data-bs-target="#modal-report-indicator">
                <i class="bi bi-flag-fill me-1"></i>Report Suspicious Number / UPI
            </button>
            <a href="detection-history.php" class="btn btn-sm btn-outline-secondary">
                <i class="bi bi-clock-history me-1"></i>History
            </a>
        </div>
    </div>

    <div class="row g-4">
        <!-- Left Column: Module 5 - Phone Number Investigation -->
        <div class="col-lg-6">
            <div class="fg-card h-100">
                <div class="fg-card-header d-flex justify-content-between align-items-center">
                    <span class="fw-bold" style="color: var(--fg-navy-primary);">
                        <i class="bi bi-telephone-x text-danger me-2"></i>Fraudulent Phone Number Investigation
                    </span>
                    <span class="badge badge-status-neutral">+91 &amp; E.164</span>
                </div>
                <div class="fg-card-body p-4">
                    <form onsubmit="PhoneUpiModule.checkPhone(event)">
                        <label for="phone-input" class="form-label-fg">Phone Number</label>
                        <div class="input-group fg-input-stack mb-2">
                            <input type="text" id="phone-input" class="form-control form-control-fg font-monospace"
                                   placeholder="e.g. +91 79901 88210 or 9820144823" required>
                            <button type="submit" id="btn-check-phone" class="btn-fg-primary">
                                <i class="bi bi-search me-1"></i>Check Number
                            </button>
                        </div>
                        <div class="d-flex flex-wrap gap-1 mb-3 small">
                            <span class="text-secondary me-1">Samples:</span>
                            <button type="button" class="btn btn-sm btn-light border py-0 px-2" onclick="PhoneUpiModule.testPhone('+91 79901 88210')">Verified Fraud (+91 7990188210)</button>
                            <button type="button" class="btn btn-sm btn-light border py-0 px-2" onclick="PhoneUpiModule.testPhone('+91 76002 91823')">Pending Report</button>
                            <button type="button" class="btn btn-sm btn-light border py-0 px-2" onclick="PhoneUpiModule.testPhone('1930')">Helpline 1930</button>
                        </div>
                    </form>

                    <!-- Phone DB Summary Panel -->
                    <div id="phone-meta-box" class="d-none p-3 rounded border mb-3" style="background-color: #F8FAFB;">
                        <div class="row g-2 small">
                            <div class="col-6">
                                <span class="text-secondary d-block">Normalized E.164</span>
                                <strong class="font-monospace" id="ph-norm"></strong>
                            </div>
                            <div class="col-6">
                                <span class="text-secondary d-block">Country / Type</span>
                                <strong id="ph-country"></strong>
                            </div>
                            <div class="col-6">
                                <span class="text-secondary d-block">Database Status</span>
                                <span id="ph-db-status" class="badge"></span>
                            </div>
                            <div class="col-6">
                                <span class="text-secondary d-block">Complaint Counts</span>
                                <span id="ph-counts" class="fw-semibold"></span>
                            </div>
                        </div>
                    </div>

                    <div id="phone-result-box" class="verifier-result-box mt-0"></div>
                </div>
            </div>
        </div>

        <!-- Right Column: Module 6 - UPI ID Investigation -->
        <div class="col-lg-6">
            <div class="fg-card h-100">
                <div class="fg-card-header d-flex justify-content-between align-items-center">
                    <span class="fw-bold" style="color: var(--fg-navy-primary);">
                        <i class="bi bi-wallet2 text-primary me-2"></i>Suspicious UPI ID Investigation
                    </span>
                    <span class="badge badge-status-neutral">NPCI VPA Format</span>
                </div>
                <div class="fg-card-body p-4">
                    <form onsubmit="PhoneUpiModule.checkUpi(event)">
                        <label for="upi-input" class="form-label-fg">UPI ID (VPA) or <code>upi://pay</code> URI</label>
                        <div class="input-group fg-input-stack mb-2">
                            <input type="text" id="upi-input" class="form-control form-control-fg font-monospace"
                                   placeholder="e.g. merchant-refund-desk@paytm or name@okhdfcbank" required>
                            <button type="submit" id="btn-check-upi" class="btn-fg-navy">
                                <i class="bi bi-search me-1"></i>Check UPI ID
                            </button>
                        </div>
                        <div class="d-flex flex-wrap gap-1 mb-3 small">
                            <span class="text-secondary me-1">Samples:</span>
                            <button type="button" class="btn btn-sm btn-light border py-0 px-2" onclick="PhoneUpiModule.testUpi('merchant-refund-desk@paytm')">Verified Scam VPA</button>
                            <button type="button" class="btn btn-sm btn-light border py-0 px-2" onclick="PhoneUpiModule.testUpi('pay9948@axisbank')">Pending Report</button>
                            <button type="button" class="btn btn-sm btn-light border py-0 px-2" onclick="PhoneUpiModule.testUpi('demo.shop@okhdfcbank')">Unreported VPA</button>
                        </div>
                    </form>

                    <!-- UPI DB Summary Panel -->
                    <div id="upi-meta-box" class="d-none p-3 rounded border mb-3" style="background-color: #F8FAFB;">
                        <div class="row g-2 small">
                            <div class="col-6">
                                <span class="text-secondary d-block">Normalized VPA</span>
                                <strong class="font-monospace" id="upi-norm"></strong>
                            </div>
                            <div class="col-6">
                                <span class="text-secondary d-block">PSP / Bank Handle</span>
                                <strong id="upi-psp"></strong>
                            </div>
                            <div class="col-6">
                                <span class="text-secondary d-block">Database Status</span>
                                <span id="upi-db-status" class="badge"></span>
                            </div>
                            <div class="col-6">
                                <span class="text-secondary d-block">Complaint Counts</span>
                                <span id="upi-counts" class="fw-semibold"></span>
                            </div>
                        </div>
                    </div>

                    <div id="upi-result-box" class="verifier-result-box mt-0"></div>
                </div>
            </div>
        </div>
    </div>

    <!-- Privacy & Accuracy Note -->
    <div class="fg-card mt-4">
        <div class="fg-card-body p-3 small text-secondary">
            <strong style="color: var(--fg-navy-primary);"><i class="bi bi-shield-lock me-1 text-success"></i>Privacy &amp; Verification Policy:</strong>
            FraudGuard never invents personal owner identities or claims access to private bank account holder records. Absence of complaints in our database does not guarantee a caller or UPI ID is legitimate. User-submitted complaints enter as <em>Pending</em> until reviewed by an authorized SOC Administrator.
        </div>
    </div>
</div>

<!-- Modal: Report Suspicious Phone / UPI / URL Indicator -->
<div class="modal fade" id="modal-report-indicator" tabindex="-1" aria-hidden="true">
    <div class="modal-dialog">
        <div class="modal-content modal-content-fg">
            <form id="form-report-indicator" onsubmit="PhoneUpiModule.submitReport(event)">
                <div class="modal-header modal-header-fg">
                    <h5 class="modal-title fw-bold" style="color: var(--fg-navy-primary);">
                        <i class="bi bi-flag-fill text-danger me-2"></i>Report Suspicious Fraud Indicator
                    </h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
                </div>
                <div class="modal-body p-4">
                    <div class="mb-3">
                        <label class="form-label-fg">Indicator Type</label>
                        <select id="rep-ind-type" class="form-select form-select-fg" required>
                            <option value="phone">Phone Number (+91 / International)</option>
                            <option value="upi">UPI ID (VPA)</option>
                            <option value="url">Malicious URL / Domain</option>
                        </select>
                    </div>
                    <div class="mb-3">
                        <label class="form-label-fg">Indicator Value</label>
                        <input type="text" id="rep-ind-value" class="form-control form-control-fg font-monospace" placeholder="+91 98XXXXXXXX or scammer@ybl" required>
                    </div>
                    <div class="mb-3">
                        <label class="form-label-fg">Fraud Category</label>
                        <select id="rep-ind-cat" class="form-select form-select-fg" required>
                            <?php foreach (FRAUD_CATEGORIES as $k => $c): ?>
                                <option value="<?= e($k) ?>"><?= e($c['label']) ?></option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                    <div class="mb-3">
                        <label class="form-label-fg">What happened? (Required)</label>
                        <textarea id="rep-ind-desc" class="form-control form-control-fg" rows="3" minlength="10" placeholder="Describe how this number or UPI ID attempted fraud..." required></textarea>
                    </div>
                    <div class="mb-2">
                        <label class="form-label-fg">Reference / Evidence Note (Optional)</label>
                        <input type="text" id="rep-ind-ev" class="form-control form-control-fg" placeholder="e.g. UTR number, SMS header, or incident ref">
                    </div>
                    <div id="rep-ind-msg" class="small mt-2"></div>
                </div>
                <div class="modal-footer modal-footer-fg">
                    <button type="button" class="btn btn-sm btn-outline-secondary" data-bs-dismiss="modal">Cancel</button>
                    <button type="submit" id="btn-rep-ind-submit" class="btn-fg-danger btn-sm px-3">Submit for Admin Review</button>
                </div>
            </form>
        </div>
    </div>
</div>

<script>
const PhoneUpiModule = {
    statusBadge(st) {
        const map = {
            'admin_verified': ['bg-danger', 'Admin-Verified'],
            'multiple_complaints': ['bg-warning text-dark', 'Multiple Complaints'],
            'previously_reported': ['bg-info text-dark', 'Previously Reported'],
            'disputed': ['bg-secondary', 'Disputed'],
            'no_reports': ['bg-success', 'No Previous Reports'],
            'insufficient_information': ['bg-secondary', 'Insufficient Info']
        };
        const [cls, lbl] = map[st] || ['bg-secondary', st];
        return { cls: `badge ${cls}`, lbl };
    },

    testPhone(val) {
        document.getElementById('phone-input').value = val;
        this.checkPhone();
    },

    testUpi(val) {
        document.getElementById('upi-input').value = val;
        this.checkUpi();
    },

    async checkPhone(e = null) {
        if (e) e.preventDefault();
        const phone = document.getElementById('phone-input')?.value.trim() || '';
        if (!phone) return;

        const btn = document.getElementById('btn-check-phone');
        btn.disabled = true;
        btn.innerHTML = '<span class="spinner-border spinner-border-sm"></span>';

        try {
            const res = await App.postJson('api/detect_phone.php', { phone });
            if (!res.success) { alert(res.error); return; }
            const d = res.data;
            const cr = d.community_report || {};
            const sb = this.statusBadge(d.database_status);

            document.getElementById('phone-meta-box').classList.remove('d-none');
            document.getElementById('ph-norm').textContent = d.normalized_number || 'Invalid';
            document.getElementById('ph-country').textContent = `${d.country_label || ''} (${d.number_type || 'N/A'})`;
            const stEl = document.getElementById('ph-db-status');
            stEl.className = sb.cls;
            stEl.textContent = sb.lbl;
            document.getElementById('ph-counts').textContent = `Total: ${cr.total_reports || 0} | Verified: ${cr.verified_reports || 0} | Pending: ${cr.pending_reports || 0}`;

            App.renderDetectionReport('phone-result-box', d);
        } catch (err) {
            alert('Phone check request failed.');
        } finally {
            btn.disabled = false;
            btn.innerHTML = '<i class="bi bi-search me-1"></i>Check Number';
        }
    },

    async checkUpi(e = null) {
        if (e) e.preventDefault();
        const upi = document.getElementById('upi-input')?.value.trim() || '';
        if (!upi) return;

        const btn = document.getElementById('btn-check-upi');
        btn.disabled = true;
        btn.innerHTML = '<span class="spinner-border spinner-border-sm"></span>';

        try {
            const res = await App.postJson('api/detect_upi.php', { upi });
            if (!res.success) { alert(res.error); return; }
            const d = res.data;
            const cr = d.community_report || {};
            const sb = this.statusBadge(d.database_status);

            document.getElementById('upi-meta-box').classList.remove('d-none');
            document.getElementById('upi-norm').textContent = d.normalized_upi || 'Invalid';
            document.getElementById('upi-psp').textContent = d.psp_provider || 'N/A';
            const stEl = document.getElementById('upi-db-status');
            stEl.className = sb.cls;
            stEl.textContent = sb.lbl;
            document.getElementById('upi-counts').textContent = `Total: ${cr.total_reports || 0} | Verified: ${cr.verified_reports || 0} | Pending: ${cr.pending_reports || 0}`;

            App.renderDetectionReport('upi-result-box', d);
        } catch (err) {
            alert('UPI check request failed.');
        } finally {
            btn.disabled = false;
            btn.innerHTML = '<i class="bi bi-search me-1"></i>Check UPI ID';
        }
    },

    async submitReport(e) {
        e.preventDefault();
        const btn = document.getElementById('btn-rep-ind-submit');
        const msg = document.getElementById('rep-ind-msg');
        btn.disabled = true;

        try {
            const payload = {
                indicator_type: document.getElementById('rep-ind-type').value,
                indicator_value: document.getElementById('rep-ind-value').value.trim(),
                category: document.getElementById('rep-ind-cat').value,
                description: document.getElementById('rep-ind-desc').value.trim(),
                evidence_text: document.getElementById('rep-ind-ev').value.trim()
            };
            const res = await App.postJson('api/report_indicator.php', payload);
            if (res.success) {
                msg.className = 'small text-success fw-semibold';
                msg.textContent = res.message;
                document.getElementById('form-report-indicator').reset();
                App.showToast('INDICATOR REPORTED', `${payload.indicator_value} submitted as pending review.`, 'success');
            } else {
                msg.className = 'small text-danger fw-semibold';
                msg.textContent = res.error || 'Report submission failed.';
            }
        } catch (err) {
            msg.className = 'small text-danger';
            msg.textContent = 'Network error submitting report.';
        } finally {
            btn.disabled = false;
        }
    }
};
</script>

<?php include __DIR__ . '/includes/footer.php'; ?>
