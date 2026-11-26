<?php
/**
 * FraudGuard - Module 4: Malicious URL & Website Fraud Detection
 * Local domain/lexical analysis, SSRF-safe redirect inspection, community DB lookup,
 * and configurable VirusTotal + Google Safe Browsing integration.
 */
require_once __DIR__ . '/includes/engine/autoload.php';
include __DIR__ . '/includes/header.php';
include __DIR__ . '/includes/detection_nav.php';
?>

<div class="container-fluid px-lg-4 py-4">
    <div class="fg-page-banner d-flex flex-wrap justify-content-between align-items-center gap-3">
        <div class="position-relative" style="z-index: 2;">
            <span class="badge bg-white bg-opacity-10 text-warning border border-white border-opacity-25 mb-1">Module 4 &bull; SSRF-Safe Link Inspector</span>
            <h1 class="h3 fw-bold mb-1">Malicious URL &amp; Website Detector</h1>
            <p class="small mb-0">
                Inspect suspicious banking, KYC, delivery, or shortened URLs safely without visiting them in your browser. Combines local heuristics, redirect tracing, and external reputation APIs.
            </p>
        </div>
        <a href="detection-history.php?type=url" class="btn btn-sm btn-outline-secondary position-relative" style="z-index: 2;">
            <i class="bi bi-clock-history me-1"></i>URL Scan History
        </a>
    </div>

    <div class="row g-4">
        <div class="col-lg-5">
            <div class="fg-card mb-4">
                <div class="fg-card-header">
                    <span class="fw-bold" style="color: var(--fg-navy-primary);">
                        <i class="bi bi-link-45deg text-warning me-2"></i>Submit URL for Investigation
                    </span>
                </div>
                <div class="fg-card-body p-4">
                    <form id="url-check-form" onsubmit="UrlModule.analyze(event)">
                        <div class="mb-3">
                            <label for="url-input" class="form-label-fg">Suspicious Website URL</label>
                            <input type="text" id="url-input" class="form-control form-control-fg font-monospace"
                                   placeholder="https://sbi-kyc-update-secure.xyz/login" required>
                            <small class="text-secondary">FraudGuard never loads the site in your browser. Private/loopback IPs are blocked by SSRF policy.</small>
                        </div>

                        <div class="d-flex flex-column gap-2 mb-3 p-3 rounded border" style="background-color: #FAFCFD;">
                            <div class="form-check form-switch">
                                <input class="form-check-input" type="checkbox" id="opt-redirects" checked>
                                <label class="form-check-label small fw-semibold" for="opt-redirects">Inspect Server-Side Redirect Chain (SSRF-Protected)</label>
                            </div>
                            <div class="form-check form-switch">
                                <input class="form-check-input" type="checkbox" id="opt-external" checked>
                                <label class="form-check-label small fw-semibold" for="opt-external">Query VirusTotal &amp; Google Safe Browsing (If Configured)</label>
                            </div>
                        </div>

                        <div class="mb-3">
                            <div class="small text-secondary mb-1">Test samples:</div>
                            <div class="d-flex flex-wrap gap-1">
                                <button type="button" class="btn btn-sm btn-light border" onclick="UrlModule.setSample('https://sbi-kyc-update-secure.xyz/login')">Fake SBI KYC</button>
                                <button type="button" class="btn btn-sm btn-light border" onclick="UrlModule.setSample('http://185.220.101.42/QuickSupport.apk')">Raw IP + APK</button>
                                <button type="button" class="btn btn-sm btn-light border" onclick="UrlModule.setSample('https://bit.ly/3xyzDemo')">URL Shortener</button>
                                <button type="button" class="btn btn-sm btn-light border" onclick="UrlModule.setSample('https://www.rbi.org.in')">Official RBI</button>
                            </div>
                        </div>

                        <button type="submit" id="btn-check-url" class="btn-fg-primary w-100">
                            <i class="bi bi-shield-check me-1"></i>Investigate URL
                        </button>
                    </form>
                </div>
            </div>

            <div class="fg-card">
                <div class="fg-card-body p-3 small text-secondary">
                    <strong style="color: var(--fg-navy-primary);" class="d-block mb-1"><i class="bi bi-lock me-1 text-primary"></i>HTTPS Notice</strong>
                    Having a valid HTTPS padlock does <strong>NOT</strong> mean a website is genuine. Phishing sites routinely use free SSL certificates. Always verify the exact domain name.
                </div>
            </div>
        </div>

        <div class="col-lg-7">
            <div class="fg-card h-100">
                <div class="fg-card-header d-flex justify-content-between align-items-center">
                    <span class="fw-bold" style="color: var(--fg-navy-primary);">
                        <i class="bi bi-globe2 text-primary me-2"></i>URL Investigation Findings
                    </span>
                    <span id="url-domain-badge" class="badge badge-status-neutral font-monospace">Ready</span>
                </div>
                <div class="fg-card-body p-4">
                    <div id="url-empty-state" class="text-center text-secondary py-5">
                        <i class="bi bi-link-45deg display-4 text-muted d-block mb-2"></i>
                        Paste any URL on the left to inspect domain structure, lookalike brand spoofing, redirects, and threat reputation.
                    </div>

                    <!-- External Reputation & Redirect Panels -->
                    <div id="url-extra-panels" class="d-none mb-3">
                        <div class="row g-3 mb-3">
                            <div class="col-md-6">
                                <div class="p-3 rounded border bg-white h-100">
                                    <div class="small fw-bold text-uppercase mb-2" style="color: var(--fg-navy-primary);">External Reputation APIs</div>
                                    <div id="url-ext-providers" class="small text-secondary"></div>
                                </div>
                            </div>
                            <div class="col-md-6">
                                <div class="p-3 rounded border bg-white h-100">
                                    <div class="small fw-bold text-uppercase mb-2" style="color: var(--fg-navy-primary);">Redirect Chain &amp; SSRF Check</div>
                                    <div id="url-redirect-info" class="small text-secondary"></div>
                                </div>
                            </div>
                        </div>
                    </div>

                    <div id="url-result-box" class="verifier-result-box mt-0"></div>
                </div>
            </div>
        </div>
    </div>
</div>

<script>
const UrlModule = {
    setSample(val) {
        document.getElementById('url-input').value = val;
        this.analyze();
    },

    async analyze(e = null) {
        if (e) e.preventDefault();
        const url = document.getElementById('url-input')?.value.trim() || '';
        if (!url) return;

        const btn = document.getElementById('btn-check-url');
        btn.disabled = true;
        btn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span>Inspecting URL...';

        try {
            const res = await App.postJson('api/detect_url.php', {
                url,
                inspect_redirects: document.getElementById('opt-redirects')?.checked ? '1' : '0',
                check_external: document.getElementById('opt-external')?.checked ? '1' : '0'
            });

            if (!res.success) {
                alert(res.error || 'URL check failed.');
                return;
            }

            const d = res.data;
            document.getElementById('url-empty-state')?.classList.add('d-none');
            document.getElementById('url-extra-panels')?.classList.remove('d-none');
            document.getElementById('url-domain-badge').textContent = d.normalized_domain || 'Invalid URL';

            // External reputation breakdown
            const providers = d.external_reputation_status?.providers || {};
            const provHtml = Object.keys(providers).length
                ? Object.values(providers).map(p => {
                    const icon = p.malicious ? 'bi-x-octagon-fill text-danger'
                        : (p.status === 'checked' ? 'bi-check-circle-fill text-success' : 'bi-dash-circle text-secondary');
                    return `<div class="mb-2"><i class="bi ${icon} me-1"></i><strong>${App.escapeHtml(p.provider)}:</strong> ${App.escapeHtml(p.message)}</div>`;
                }).join('')
                : '<div>External checks skipped by user option.</div>';
            document.getElementById('url-ext-providers').innerHTML = provHtml;

            // Redirect breakdown
            const red = d.redirect_analysis || {};
            let redHtml = '';
            if (red.blocked_ssrf) {
                redHtml = `<div class="text-danger fw-semibold"><i class="bi bi-shield-fill-exclamation me-1"></i>Blocked by SSRF Guard: ${App.escapeHtml(red.error)}</div>`;
            } else if (!red.checked) {
                redHtml = `<div>${App.escapeHtml(red.error || 'Redirect tracing disabled.')}</div>`;
            } else {
                const hops = (red.chain || []).map(h =>
                    `<div class="font-monospace mb-1" style="font-size:0.76rem;">#${h.hop} [${h.status_code || 'ERR'}] ${App.escapeHtml(h.url)}</div>`
                ).join('');
                redHtml = `<div>Hops: <strong>${red.hops}</strong></div>${hops}`;
            }
            document.getElementById('url-redirect-info').innerHTML = redHtml;

            App.renderDetectionReport('url-result-box', d);
        } catch (err) {
            console.error(err);
            alert('Network error calling URL inspector.');
        } finally {
            btn.disabled = false;
            btn.innerHTML = '<i class="bi bi-shield-check me-1"></i>Investigate URL';
        }
    }
};
</script>

<?php include __DIR__ . '/includes/footer.php'; ?>
