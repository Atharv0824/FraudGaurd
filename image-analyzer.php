<?php
/**
 * FraudGuard - Module 7: Image & Fake Payment Screenshot Analysis
 * - Secure image upload validation (JPEG/PNG/WEBP, max 5MB)
 * - OCR extraction (Server Tesseract CLI when present + Browser Tesseract.js fallback)
 * - Payment field parsing & inconsistency detection (UTR, UPI IDs, amounts, dates, status)
 * - EXIF & editing software metadata checks
 * - Cross-checks extracted UPI IDs & phone numbers against Threat Database
 */
require_once __DIR__ . '/includes/engine/autoload.php';
include __DIR__ . '/includes/header.php';
include __DIR__ . '/includes/detection_nav.php';
?>

<div class="container-fluid px-lg-4 py-4">
    <div class="fg-page-banner d-flex flex-wrap justify-content-between align-items-center gap-3">
        <div class="position-relative" style="z-index: 2;">
            <span class="badge bg-white bg-opacity-10 text-success border border-white border-opacity-25 mb-1">Module 7 &bull; OCR &amp; Screenshot Forensics</span>
            <h1 class="h3 fw-bold mb-1">Image &amp; Fake Payment Screenshot Analyzer</h1>
            <p class="small mb-0">
                Inspect UPI/bank payment screenshots, suspicious ads, or receipts for missing transaction references, conflicting amounts, flagged UPI IDs, and editing software signatures.
            </p>
        </div>
        <a href="detection-history.php?type=image" class="btn btn-sm btn-outline-secondary position-relative" style="z-index: 2;">
            <i class="bi bi-clock-history me-1"></i>Image Scan History
        </a>
    </div>

    <div class="row g-4">
        <div class="col-lg-5">
            <div class="fg-card mb-4">
                <div class="fg-card-header">
                    <span class="fw-bold" style="color: var(--fg-navy-primary);">
                        <i class="bi bi-file-earmark-image text-success me-2"></i>Upload Screenshot or Image
                    </span>
                </div>
                <div class="fg-card-body p-4">
                    <form id="image-analyze-form" onsubmit="ImageModule.analyze(event)">
                        <div class="mb-3">
                            <label for="img-context" class="form-label-fg">Image Context Type</label>
                            <select id="img-context" class="form-select form-select-fg">
                                <option value="payment_screenshot">UPI / Bank Payment Screenshot</option>
                                <option value="receipt">Merchant / Transfer Receipt</option>
                                <option value="advertisement">Suspicious Social Media / Job Ad</option>
                                <option value="general">General Suspicious Image</option>
                            </select>
                        </div>

                        <div class="mb-3">
                            <label for="img-file" class="form-label-fg">Select Image (JPEG, PNG, WEBP — Max 5 MB)</label>
                            <input type="file" id="img-file" class="form-control form-control-fg" accept="image/jpeg,image/png,image/webp" required>
                        </div>

                        <div id="img-preview-box" class="d-none text-center p-3 rounded border mb-3" style="background-color: #FAFCFD;">
                            <img id="img-preview-el" src="" alt="Uploaded Image Preview" style="max-height: 240px; max-width: 100%; border-radius: 6px;">
                            <div id="img-file-info" class="small text-secondary mt-2"></div>
                        </div>

                        <div class="form-check form-switch mb-3">
                            <input class="form-check-input" type="checkbox" id="opt-browser-ocr" checked>
                            <label class="form-check-label small fw-semibold" for="opt-browser-ocr">
                                Run Browser OCR (Tesseract.js) if Server OCR is unavailable
                            </label>
                        </div>

                        <div id="img-progress-wrap" class="d-none mb-3">
                            <div class="small fw-semibold text-primary mb-1" id="img-progress-text">Running OCR &amp; metadata inspection...</div>
                            <div class="progress" style="height: 8px;">
                                <div id="img-progress-bar" class="progress-bar progress-bar-striped progress-bar-animated bg-success" style="width: 30%;"></div>
                            </div>
                        </div>

                        <div class="d-grid gap-2">
                            <button type="submit" id="btn-analyze-img" class="btn-fg-primary w-100">
                                <i class="bi bi-shield-check me-1"></i>Analyze Screenshot
                            </button>
                            <button type="button" id="btn-sample-img" class="btn btn-sm btn-outline-secondary" onclick="ImageModule.loadFakeSample()">
                                <i class="bi bi-magic me-1 text-danger"></i>Load Fake Payment Screenshot Sample
                            </button>
                        </div>
                    </form>
                </div>
            </div>

            <div class="fg-card">
                <div class="fg-card-body p-3 small text-secondary">
                    <strong style="color: var(--fg-navy-primary);" class="d-block mb-1"><i class="bi bi-info-circle me-1 text-primary"></i>Honest Forensics Policy</strong>
                    FraudGuard inspects real EXIF/software metadata, OCR-extracted payment fields (UTR, UPI IDs, amounts), and database matches. When automated evidence is insufficient, the result is marked <em>Inconclusive</em> rather than inventing certainty.
                </div>
            </div>
        </div>

        <div class="col-lg-7">
            <div class="fg-card h-100">
                <div class="fg-card-header d-flex justify-content-between align-items-center">
                    <span class="fw-bold" style="color: var(--fg-navy-primary);">
                        <i class="bi bi-clipboard2-data text-primary me-2"></i>Screenshot Forensics &amp; OCR Report
                    </span>
                    <span id="img-class-badge" class="badge badge-status-neutral">Ready</span>
                </div>
                <div class="fg-card-body p-4">
                    <div id="img-empty-state" class="text-center text-secondary py-5">
                        <i class="bi bi-image display-4 text-muted d-block mb-2"></i>
                        Upload a payment screenshot or suspicious image on the left to extract OCR text, validate payment fields, and inspect tampering indicators.
                    </div>

                    <!-- Extracted Payment Fields & Metadata -->
                    <div id="img-details-wrap" class="d-none mb-3">
                        <div class="row g-3 mb-3">
                            <div class="col-md-6">
                                <div class="p-3 rounded border bg-white h-100 small">
                                    <div class="fw-bold text-uppercase mb-2" style="color: var(--fg-navy-primary);">Extracted Payment Fields</div>
                                    <div id="img-fields-box" class="text-secondary"></div>
                                </div>
                            </div>
                            <div class="col-md-6">
                                <div class="p-3 rounded border bg-white h-100 small">
                                    <div class="fw-bold text-uppercase mb-2" style="color: var(--fg-navy-primary);">Metadata &amp; File Integrity</div>
                                    <div id="img-meta-box" class="text-secondary"></div>
                                </div>
                            </div>
                        </div>

                        <div class="mb-3">
                            <div class="small fw-bold text-uppercase mb-1" style="color: var(--fg-navy-primary);">OCR Extracted Text (<span id="img-ocr-engine"></span>)</div>
                            <div id="img-ocr-text" class="evidence-box" style="max-height: 150px; overflow-y: auto;"></div>
                        </div>
                    </div>

                    <div id="img-result-box" class="verifier-result-box mt-0"></div>
                </div>
            </div>
        </div>
    </div>
</div>

<!-- Optional Browser OCR Fallback (Tesseract.js) -->
<script src="https://cdn.jsdelivr.net/npm/tesseract.js@5/dist/tesseract.min.js"></script>
<script>
const ImageModule = {
    init() {
        document.getElementById('img-file')?.addEventListener('change', (e) => {
            const f = e.target.files?.[0];
            if (!f) return;
            const reader = new FileReader();
            reader.onload = (ev) => {
                document.getElementById('img-preview-el').src = ev.target?.result;
                document.getElementById('img-file-info').textContent = `${f.name} (${(f.size / 1024).toFixed(1)} KB, ${f.type || 'image'})`;
                document.getElementById('img-preview-box').classList.remove('d-none');
            };
            reader.readAsDataURL(f);
        });
    },

    async loadFakeSample() {
        try {
            const resp = await fetch('assets/samples/fake-payment-screenshot.png');
            if (!resp.ok) throw new Error('Sample screenshot missing');
            const blob = await resp.blob();
            const file = new File([blob], 'fake-payment-screenshot.png', { type: 'image/png' });
            const dt = new DataTransfer();
            dt.items.add(file);
            const inp = document.getElementById('img-file');
            inp.files = dt.files;
            inp.dispatchEvent(new Event('change'));
            document.getElementById('img-context').value = 'payment_screenshot';
            await this.analyze(new Event('submit'));
        } catch (err) {
            alert('Could not load fake screenshot sample: ' + err.message);
        }
    },

    async analyze(e) {
        e.preventDefault();
        const fileInput = document.getElementById('img-file');
        const file = fileInput?.files?.[0];
        if (!file) return;
        if (file.size > 5 * 1024 * 1024) {
            alert('File exceeds 5 MB maximum upload limit.');
            return;
        }

        const btn = document.getElementById('btn-analyze-img');
        const progWrap = document.getElementById('img-progress-wrap');
        const progBar = document.getElementById('img-progress-bar');
        const progTxt = document.getElementById('img-progress-text');

        btn.disabled = true;
        progWrap.classList.remove('d-none');
        progBar.style.width = '25%';

        let clientOcrText = '';
        if (document.getElementById('opt-browser-ocr')?.checked && typeof Tesseract !== 'undefined') {
            try {
                progTxt.textContent = 'Running OCR text extraction in browser...';
                const worker = await Tesseract.createWorker('eng');
                const { data: { text } } = await worker.recognize(file);
                await worker.terminate();
                clientOcrText = (text || '').trim();
                progBar.style.width = '65%';
            } catch (ocrErr) {
                console.warn('Browser OCR fallback skipped:', ocrErr);
            }
        }

        progTxt.textContent = 'Running server validation, EXIF metadata, and threat DB checks...';
        progBar.style.width = '85%';

        try {
            const fd = new FormData();
            fd.append('image', file);
            fd.append('context_type', document.getElementById('img-context').value);
            fd.append('client_ocr', clientOcrText);
            fd.append('csrf_token', App.csrfToken());

            const resp = await fetch('api/detect_image.php', { method: 'POST', body: fd });
            const res = await resp.json();

            if (!res.success) {
                alert(res.error || 'Image analysis failed.');
                return;
            }

            const d = res.data;
            document.getElementById('img-empty-state')?.classList.add('d-none');
            document.getElementById('img-details-wrap')?.classList.remove('d-none');
            document.getElementById('img-class-badge').textContent = (d.image_classification || '').replace(/_/g, ' ').toUpperCase();

            const pf = d.extracted_payment_fields || {};
            document.getElementById('img-fields-box').innerHTML = `
                <div><strong>UTR / Txn IDs:</strong> ${pf.utr_ids?.length ? App.escapeHtml(pf.utr_ids.join(', ')) : '<span class="text-muted">None detected</span>'}</div>
                <div><strong>UPI IDs:</strong> ${pf.upi_ids?.length ? App.escapeHtml(pf.upi_ids.join(', ')) : '<span class="text-muted">None detected</span>'}</div>
                <div><strong>Amounts:</strong> ${pf.unique_amounts?.length ? App.escapeHtml(pf.unique_amounts.join(', ')) : '<span class="text-muted">None detected</span>'}</div>
                <div><strong>Dates:</strong> ${pf.dates?.length ? App.escapeHtml(pf.dates.join(', ')) : '<span class="text-muted">None detected</span>'}</div>
                <div><strong>Status Keywords:</strong> ${pf.status_keywords?.length ? App.escapeHtml(pf.status_keywords.join(', ')) : '<span class="text-muted">None detected</span>'}</div>
            `;

            const mi = d.metadata_inspection || {};
            document.getElementById('img-meta-box').innerHTML = `
                <div><strong>Dimensions:</strong> ${d.file_meta?.width} x ${d.file_meta?.height} px (${d.file_meta?.mime})</div>
                <div><strong>SHA-256:</strong> <span class="font-monospace">${App.escapeHtml((d.file_hash_sha256 || '').slice(0, 20))}...</span></div>
                <div><strong>Editing Software:</strong> ${mi.editing_software?.length ? '<span class="text-danger fw-bold">' + App.escapeHtml(mi.editing_software.join(', ')) + '</span>' : 'None detected'}</div>
                <div><strong>Compression:</strong> ${App.escapeHtml(mi.compression_note || '')}</div>
            `;

            document.getElementById('img-ocr-engine').textContent = d.ocr?.engine || 'unavailable';
            document.getElementById('img-ocr-text').textContent = d.ocr?.text || d.ocr?.message || 'No text extracted.';

            App.renderDetectionReport('img-result-box', d);
        } catch (err) {
            console.error(err);
            alert('Network error uploading image for analysis.');
        } finally {
            progWrap.classList.add('d-none');
            btn.disabled = false;
        }
    }
};

document.addEventListener('DOMContentLoaded', () => ImageModule.init());
</script>

<?php include __DIR__ . '/includes/footer.php'; ?>
