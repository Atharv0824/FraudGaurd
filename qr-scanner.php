<?php
/**
 * FraudGuard - Module 3: QR Code Fraud Detection
 * Supports QR image upload with preview, live camera scanning (jsQR),
 * UPI/URL extraction, central engine analysis, and 1-click incident escalation.
 */
require_once __DIR__ . '/includes/engine/autoload.php';
include __DIR__ . '/includes/header.php';
include __DIR__ . '/includes/detection_nav.php';
?>

<div class="container-fluid px-lg-4 py-4">
    <div class="fg-page-banner d-flex flex-wrap justify-content-between align-items-center gap-3">
        <div class="position-relative" style="z-index: 2;">
            <span class="badge bg-white bg-opacity-10 text-info border border-white border-opacity-25 mb-1">Module 3 &bull; QR Code Security</span>
            <h1 class="h3 fw-bold mb-1">QR Code Fraud Detector</h1>
            <p class="small mb-0">
                Safely decode QR code images or camera feeds without opening links or triggering payments. Extracts URLs and UPI IDs and checks them against FraudGuard threat intelligence.
            </p>
        </div>
        <a href="detection-history.php?type=qr" class="btn btn-sm btn-outline-secondary position-relative" style="z-index: 2;">
            <i class="bi bi-clock-history me-1"></i>QR Scan History
        </a>
    </div>

    <div class="row g-4">
        <!-- Left: Upload / Camera Input -->
        <div class="col-lg-5">
            <div class="fg-card mb-4">
                <div class="fg-card-header d-flex justify-content-between align-items-center">
                    <span class="fw-bold" style="color: var(--fg-navy-primary);">
                        <i class="bi bi-qr-code-scan text-primary me-2"></i>Upload or Scan QR Code
                    </span>
                    <span class="badge badge-status-neutral">Never Auto-Opens Links</span>
                </div>
                <div class="fg-card-body p-4">
                    <!-- Upload Image -->
                    <div class="mb-3">
                        <label for="qr-file-input" class="form-label-fg">Upload QR Code Image (PNG, JPG, WEBP)</label>
                        <input type="file" id="qr-file-input" class="form-control form-control-fg" accept="image/png,image/jpeg,image/webp,image/gif">
                        <small class="text-secondary">Max 5 MB. Previewed and decoded locally before server security analysis.</small>
                    </div>

                    <!-- Preview Box -->
                    <div id="qr-preview-wrap" class="d-none mb-3 text-center p-3 rounded border" style="background-color: #FAFCFD;">
                        <img id="qr-preview-img" src="" alt="QR Preview" style="max-height: 220px; max-width: 100%; border-radius: 6px;">
                        <div class="small text-secondary mt-2" id="qr-decode-status"></div>
                    </div>

                    <!-- Camera Scanner -->
                    <div class="mb-3 pt-3 border-top" style="border-color: var(--fg-border-light) !important;">
                        <div class="d-flex justify-content-between align-items-center mb-2">
                            <span class="form-label-fg mb-0">Live Webcam / Mobile Camera Scan</span>
                            <button type="button" id="btn-start-camera" class="btn btn-sm btn-outline-primary">
                                <i class="bi bi-camera-video me-1"></i>Start Camera
                            </button>
                            <button type="button" id="btn-stop-camera" class="btn btn-sm btn-outline-danger d-none">
                                <i class="bi bi-stop-circle me-1"></i>Stop Camera
                            </button>
                        </div>
                        <div id="qr-camera-wrap" class="d-none text-center p-2 rounded border bg-dark">
                            <video id="qr-video" autoplay muted playsinline style="width: 100%; max-height: 280px; border-radius: 6px; object-fit: cover; background: #0B1B29;"></video>
                            <canvas id="qr-canvas" class="d-none"></canvas>
                            <div class="small text-light mt-1">Point a QR code at your camera...</div>
                        </div>
                    </div>

                    <!-- Extracted / Manual Payload -->
                    <div class="mb-3 pt-3 border-top" style="border-color: var(--fg-border-light) !important;">
                        <label for="qr-payload-input" class="form-label-fg">Decoded QR Content (Editable for Testing)</label>
                        <textarea id="qr-payload-input" class="form-control form-control-fg font-monospace" rows="3"
                                  placeholder="Decoded QR payload appears here (e.g. upi://pay?pa=... or https://...)"></textarea>
                    </div>

                    <div class="d-flex flex-wrap justify-content-between align-items-center gap-2">
                        <div class="d-flex gap-1 flex-wrap">
                            <button type="button" class="btn btn-sm btn-outline-danger" onclick="QrModule.loadSampleQrImage()"><i class="bi bi-image me-1"></i>Test Fake QR Image</button>
                            <button type="button" class="btn btn-sm btn-light border" onclick="QrModule.testSample('upi://pay?pa=merchant-refund-desk@paytm&pn=Refund%20Desk&am=15000&cu=INR&tn=Scan%20to%20receive%20refund')">Sample: Scam UPI QR</button>
                            <button type="button" class="btn btn-sm btn-light border" onclick="QrModule.testSample('https://sbi-kyc-update-secure.xyz/verify')">Sample: Phishing QR</button>
                            <button type="button" class="btn btn-sm btn-light border" onclick="QrModule.testSample('https://www.npci.org.in')">Sample: Safe URL</button>
                        </div>
                        <button type="button" id="btn-analyze-qr" class="btn-fg-primary" onclick="QrModule.analyzePayload()">
                            <i class="bi bi-shield-check me-1"></i>Analyze QR Payload
                        </button>
                    </div>
                </div>
            </div>

            <div class="fg-card">
                <div class="fg-card-body p-3 small text-secondary">
                    <strong class="text-danger d-block mb-1"><i class="bi bi-exclamation-triangle-fill me-1"></i>UPI QR Safety Reminder</strong>
                    Entering your UPI PIN after scanning a QR code <strong>ALWAYS sends money out of your bank account</strong>. Never scan a QR code to receive refunds, OLX payments, or cashback.
                </div>
            </div>
        </div>

        <!-- Right: Analysis Output -->
        <div class="col-lg-7">
            <div class="fg-card h-100">
                <div class="fg-card-header d-flex justify-content-between align-items-center">
                    <span class="fw-bold" style="color: var(--fg-navy-primary);">
                        <i class="bi bi-clipboard2-pulse text-success me-2"></i>QR Security Investigation Report
                    </span>
                    <span id="qr-type-badge" class="badge badge-status-neutral">Awaiting QR Input</span>
                </div>
                <div class="fg-card-body p-4">
                    <div id="qr-empty-state" class="text-center text-secondary py-5">
                        <i class="bi bi-qr-code display-4 text-muted d-block mb-2"></i>
                        Upload a QR image, scan via camera, or choose a test sample to inspect its destination safely.
                    </div>

                    <div id="qr-metadata-strip" class="d-none row g-2 p-3 rounded border mb-3" style="background-color: #F8FAFB;">
                        <div class="col-md-4">
                            <small class="text-secondary d-block">Decoding Status</small>
                            <span id="qr-meta-status" class="fw-bold small"></span>
                        </div>
                        <div class="col-md-4">
                            <small class="text-secondary d-block">QR Type</small>
                            <span id="qr-meta-type" class="fw-bold small"></span>
                        </div>
                        <div class="col-md-4">
                            <small class="text-secondary d-block">Target / Identifier</small>
                            <span id="qr-meta-dest" class="font-monospace small text-break"></span>
                        </div>
                        <div class="col-12 mt-2">
                            <small class="text-secondary d-block">Raw Decoded Payload (Not Executed)</small>
                            <div id="qr-meta-raw" class="evidence-box py-2 px-2 mt-1"></div>
                        </div>
                    </div>

                    <div id="qr-error-banner" class="alert alert-danger d-none mb-3" role="alert"></div>
                    <div id="qr-result-box" class="verifier-result-box mt-0"></div>
                </div>
            </div>
        </div>
    </div>
</div>

<!-- jsQR Decoder Library -->
<script src="https://cdn.jsdelivr.net/npm/jsqr@1.4.0/dist/jsQR.min.js"></script>
<script>
const QrModule = {
    stream: null,
    rafId: null,
    lastScanAt: 0,
    isAnalyzing: false,
    decoderSource: 'manual_or_sample',

    init() {
        document.getElementById('qr-file-input')?.addEventListener('change', (e) => {
            const file = e.target.files?.[0];
            if (file) this.decodeImageFile(file);
        });
        document.getElementById('btn-start-camera')?.addEventListener('click', () => this.startCamera());
        document.getElementById('btn-stop-camera')?.addEventListener('click', () => this.stopCamera());
    },

    decodeImageFile(file) {
        if (file.size > 5 * 1024 * 1024) {
            alert('QR image exceeds 5 MB limit.');
            return;
        }
        const previewWrap = document.getElementById('qr-preview-wrap');
        const previewImg  = document.getElementById('qr-preview-img');
        const statusEl    = document.getElementById('qr-decode-status');

        const reader = new FileReader();
        reader.onload = (ev) => {
            const dataUrl = ev.target?.result;
            previewImg.src = dataUrl;
            previewWrap.classList.remove('d-none');

            const img = new Image();
            img.onload = () => {
                const canvas = document.createElement('canvas');
                canvas.width = img.width;
                canvas.height = img.height;
                const ctx = canvas.getContext('2d');
                ctx.drawImage(img, 0, 0);
                const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);

                if (typeof jsQR === 'function') {
                    const code = jsQR(imgData.data, imgData.width, imgData.height, { inversionAttempts: 'attemptBoth' });
                    if (code && code.data) {
                        this.decoderSource = 'image_jsqr';
                        document.getElementById('qr-payload-input').value = code.data;
                        statusEl.innerHTML = '<span class="text-success fw-semibold"><i class="bi bi-check-circle-fill me-1"></i>QR Code decoded successfully. Running security checks...</span>';
                        this.analyzePayload(file);
                    } else {
                        this.decoderSource = 'image_unreadable';
                        document.getElementById('qr-payload-input').value = '';
                        statusEl.innerHTML = '<span class="text-danger fw-semibold"><i class="bi bi-x-circle-fill me-1"></i>No readable QR code found in this image.</span>';
                        this.analyzePayload(file);
                    }
                } else {
                    statusEl.textContent = 'Client QR library unavailable; attempting server analysis...';
                    this.analyzePayload(file);
                }
            };
            img.src = dataUrl;
        };
        reader.readAsDataURL(file);
    },

    async startCamera() {
        if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
            this.showError('Camera access is not supported in this browser or requires HTTPS / localhost.');
            return;
        }
        try {
            try {
                this.stream = await navigator.mediaDevices.getUserMedia({
                    video: { facingMode: { ideal: 'environment' }, width: { ideal: 1280 }, height: { ideal: 720 } },
                    audio: false
                });
            } catch (constraintErr) {
                this.stream = await navigator.mediaDevices.getUserMedia({ video: true, audio: false });
            }
            const video = document.getElementById('qr-video');
            video.srcObject = this.stream;
            video.muted = true;
            await video.play();
            this.lastScanAt = 0;
            document.getElementById('qr-camera-wrap').classList.remove('d-none');
            document.getElementById('btn-start-camera').classList.add('d-none');
            document.getElementById('btn-stop-camera').classList.remove('d-none');
            this.scanVideoFrame();
        } catch (err) {
            this.showError('Could not access camera: ' + (err.message || 'Permission denied.'));
        }
    },

    scanVideoFrame() {
        const video = document.getElementById('qr-video');
        const canvas = document.getElementById('qr-canvas');
        if (!this.stream || !video) {
            return;
        }
        if (video.readyState < video.HAVE_CURRENT_DATA || !video.videoWidth || !video.videoHeight) {
            this.rafId = requestAnimationFrame(() => this.scanVideoFrame());
            return;
        }
        const now = performance.now();
        if (now - this.lastScanAt < 120) {
            this.rafId = requestAnimationFrame(() => this.scanVideoFrame());
            return;
        }
        this.lastScanAt = now;

        const maxDim = 720;
        const scale = Math.min(1, maxDim / Math.max(video.videoWidth, video.videoHeight));
        canvas.width = Math.max(1, Math.round(video.videoWidth * scale));
        canvas.height = Math.max(1, Math.round(video.videoHeight * scale));
        const ctx = canvas.getContext('2d', { willReadFrequently: true });
        ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
        const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
        if (typeof jsQR === 'function') {
            const code = jsQR(imgData.data, imgData.width, imgData.height, { inversionAttempts: 'attemptBoth' });
            if (code && code.data) {
                this.decoderSource = 'webcam_jsqr';
                document.getElementById('qr-payload-input').value = code.data;
                this.stopCamera();
                this.analyzePayload();
                return;
            }
        }
        this.rafId = requestAnimationFrame(() => this.scanVideoFrame());
    },

    stopCamera() {
        if (this.rafId) cancelAnimationFrame(this.rafId);
        if (this.stream) {
            this.stream.getTracks().forEach(t => t.stop());
            this.stream = null;
        }
        document.getElementById('qr-camera-wrap')?.classList.add('d-none');
        document.getElementById('btn-start-camera')?.classList.remove('d-none');
        document.getElementById('btn-stop-camera')?.classList.add('d-none');
    },

    testSample(val) {
        this.decoderSource = 'sample_test';
        document.getElementById('qr-payload-input').value = val;
        this.analyzePayload();
    },

    async loadSampleQrImage() {
        try {
            const resp = await fetch('assets/samples/fake-scam-qr.png');
            if (!resp.ok) throw new Error('Sample QR image missing');
            const blob = await resp.blob();
            const file = new File([blob], 'fake-scam-qr.png', { type: 'image/png' });
            const dt = new DataTransfer();
            dt.items.add(file);
            const inp = document.getElementById('qr-file-input');
            inp.files = dt.files;
            this.decodeImageFile(file);
        } catch (err) {
            alert('Could not load fake QR sample image: ' + err.message);
        }
    },

    showError(message) {
        const errEl = document.getElementById('qr-error-banner');
        if (!errEl) {
            alert(message);
            return;
        }
        errEl.classList.remove('d-none');
        errEl.innerHTML = `
            <div class="d-flex justify-content-between align-items-center flex-wrap gap-2">
                <div><i class="bi bi-exclamation-triangle-fill me-2"></i><strong>QR Scan Notice:</strong> ${App.escapeHtml(message)}</div>
                <button type="button" class="btn btn-sm btn-outline-danger" onclick="QrModule.analyzePayload()">
                    <i class="bi bi-arrow-clockwise me-1"></i>Retry
                </button>
            </div>
        `;
    },

    hideError() {
        const errEl = document.getElementById('qr-error-banner');
        if (errEl) {
            errEl.classList.add('d-none');
            errEl.innerHTML = '';
        }
    },

    async refreshCsrfToken() {
        try {
            const r = await fetch('api/detect_qr.php?action=csrf', { credentials: 'same-origin' });
            const j = await r.json();
            if (j && j.csrf_token) {
                const meta = document.querySelector('meta[name="csrf-token"]');
                if (meta) meta.setAttribute('content', j.csrf_token);
                return j.csrf_token;
            }
        } catch (e) {}
        return App.csrfToken();
    },

    async sendQrRequest(uploadedFile, payload, attempt = 0) {
        const useMultipart = Boolean(uploadedFile && payload === '');
        const token = App.csrfToken();
        let resp;

        if (useMultipart) {
            const fd = new FormData();
            fd.append('qr_image', uploadedFile);
            fd.append('decoded_text', payload);
            fd.append('decoder_source', this.decoderSource);
            fd.append('csrf_token', token);
            resp = await fetch('api/detect_qr.php', {
                method: 'POST',
                credentials: 'same-origin',
                body: fd
            });
        } else {
            resp = await fetch('api/detect_qr.php', {
                method: 'POST',
                credentials: 'same-origin',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRF-Token': token
                },
                body: JSON.stringify({
                    decoded_text: payload,
                    decoder_source: this.decoderSource,
                    csrf_token: token
                })
            });
        }

        // Auto-recover from expired CSRF token (e.g., server sleep/restart) once
        if (resp.status === 403 && attempt === 0) {
            await this.refreshCsrfToken();
            return await this.sendQrRequest(uploadedFile, payload, attempt + 1);
        }

        // Auto-retry once on transient gateway / cold-start error
        if ((resp.status === 502 || resp.status === 503 || resp.status === 504) && attempt === 0) {
            await new Promise(resolve => setTimeout(resolve, 1200));
            return await this.sendQrRequest(uploadedFile, payload, attempt + 1);
        }

        const rawText = await resp.text();
        let parsed = null;
        try {
            parsed = JSON.parse(rawText);
        } catch (parseErr) {
            if (attempt === 0) {
                await new Promise(resolve => setTimeout(resolve, 1000));
                return await this.sendQrRequest(uploadedFile, payload, attempt + 1);
            }
            throw new Error(`QR detection server returned HTTP ${resp.status}. Please retry.`);
        }
        return parsed;
    },

    async analyzePayload(uploadedFile = null) {
        if (this.isAnalyzing) return;
        this.isAnalyzing = true;
        this.hideError();

        const payload = document.getElementById('qr-payload-input')?.value.trim() || '';
        const btn = document.getElementById('btn-analyze-qr');
        btn.disabled = true;
        btn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span>Analyzing...';

        try {
            let res;
            try {
                res = await this.sendQrRequest(uploadedFile, payload, 0);
            } catch (netErr) {
                // Retry once on transient network / Render wake-up failure
                await new Promise(resolve => setTimeout(resolve, 1200));
                res = await this.sendQrRequest(uploadedFile, payload, 1);
            }

            if (!res || !res.success) {
                this.showError((res && res.error) ? res.error : 'QR analysis failed.');
                return;
            }

            const d = res.data;
            document.getElementById('qr-empty-state')?.classList.add('d-none');
            document.getElementById('qr-metadata-strip')?.classList.remove('d-none');

            const badgeEl = document.getElementById('qr-type-badge');
            if (badgeEl) {
                if (d.signal === 'safe') {
                    badgeEl.className = 'badge bg-success text-white';
                    badgeEl.innerHTML = '<i class="bi bi-check-circle-fill me-1"></i>SAFE / FAIR';
                } else if (d.signal === 'unsafe') {
                    badgeEl.className = 'badge bg-danger text-white';
                    badgeEl.innerHTML = '<i class="bi bi-exclamation-octagon-fill me-1"></i>UNSAFE';
                } else {
                    badgeEl.className = 'badge badge-status-neutral';
                    badgeEl.textContent = d.qr_type_label || d.qr_type || 'QR Analyzed';
                }
            }

            document.getElementById('qr-meta-status').textContent = (d.decoding_status || 'unknown').toUpperCase();
            document.getElementById('qr-meta-type').textContent = d.qr_type_label || d.qr_type || 'N/A';
            document.getElementById('qr-meta-dest').textContent = d.destination_or_identifier || 'N/A';
            document.getElementById('qr-meta-raw').textContent = d.decoded_content || d.input_reference || '';

            App.renderDetectionReport('qr-result-box', d);
        } catch (err) {
            console.error(err);
            this.showError(err?.message || 'Unable to reach the QR detection service. Check your connection and tap Retry.');
        } finally {
            this.isAnalyzing = false;
            btn.disabled = false;
            btn.innerHTML = '<i class="bi bi-shield-check me-1"></i>Analyze QR Payload';
        }
    }
};

document.addEventListener('DOMContentLoaded', () => QrModule.init());
</script>

<?php include __DIR__ . '/includes/footer.php'; ?>
