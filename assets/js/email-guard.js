/**
 * FraudGuard - Unified Email Guard & Gmail OAuth Controller
 * Handles Gmail OAuth status, filtered & selective Gmail scanning, Pub/Sub/polling control,
 * manual/EML scanning, risk-level filtering, and detailed investigation reports.
 */

const EmailGuard = {
    monitorTimer: null,
    isMonitoring: false,
    pollMs: 6000,
    gmailConnected: false,
    oauthConfigured: false,
    seenGmailIds: new Set(),
    debounceTimer: null,
    sampleCounter: 0,
    nextPageToken: null,
    feedItems: [],
    feedFilter: 'all',
    stats: {
        scanned: 0,
        fraud: 0,
        suspicious: 0,
        safe: 0
    },

    async analyze(payload) {
        const res = await fetch('api/analyze_email.php', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRF-Token': App.csrfToken()
            },
            body: JSON.stringify(payload)
        });
        return await res.json();
    },

    renderVerdictBox(targetId, data) {
        const box = document.getElementById(targetId);
        if (!box || !data || !data.analysis) return;

        const a = data.analysis;
        const inc = data.auto_incident;
        const level = (a.risk_level || 'Low').toLowerCase();

        let cssState = 'safe';
        let iconHtml = '<i class="bi bi-check-circle-fill text-success fs-3"></i>';
        let badgeClass = 'badge-sev-low';
        let badgeLabel = `Risk Score: ${a.risk_score}/100 (${a.risk_level || 'Low'})`;

        if (level === 'critical' || level === 'high') {
            cssState = 'danger';
            iconHtml = '<i class="bi bi-exclamation-octagon-fill text-danger fs-3"></i>';
            badgeClass = level === 'critical' ? 'badge-sev-critical' : 'badge-sev-high';
        } else if (level === 'medium') {
            cssState = 'suspicious';
            iconHtml = '<i class="bi bi-exclamation-triangle-fill text-warning fs-3"></i>';
            badgeClass = 'badge-sev-medium';
        } else if (level === 'unverified' || level === 'inconclusive') {
            cssState = 'unverified';
            iconHtml = '<i class="bi bi-shield-exclamation text-secondary fs-3"></i>';
            badgeClass = 'bg-secondary-subtle text-dark border';
        }

        const auth = a.auth || {};
        const authBadges = (auth.spf || auth.dkim || auth.dmarc)
            ? `<div class="d-flex flex-wrap gap-1 mb-2 small">
                    <span class="badge bg-light text-dark border">SPF: ${App.escapeHtml(auth.spf || 'n/a')}</span>
                    <span class="badge bg-light text-dark border">DKIM: ${App.escapeHtml(auth.dkim || 'n/a')}</span>
                    <span class="badge bg-light text-dark border">DMARC: ${App.escapeHtml(auth.dmarc || 'n/a')}</span>
               </div>`
            : '';

        const flagsHtml = (a.red_flags && a.red_flags.length > 0)
            ? a.red_flags.map(f => `<div class="mb-1">&bull; ${App.escapeHtml(f)}</div>`).join('')
            : `<div>&bull; Sender domain and message content did not trigger phishing or scam rules.</div>`;

        const urlsHtml = (a.suspicious_urls && a.suspicious_urls.length > 0)
            ? `<div class="mt-2 p-2 rounded bg-white border border-danger border-opacity-25 small">
                    <strong class="text-danger"><i class="bi bi-link-45deg me-1"></i>Suspicious Links Found:</strong>
                    <div class="font-monospace text-break mt-1">${a.suspicious_urls.map(u => App.escapeHtml(u)).join('<br>')}</div>
               </div>`
            : '';

        const attachHtml = (a.attachment_names && a.attachment_names.length > 0)
            ? `<div class="mt-2 p-2 rounded bg-white border small">
                    <strong><i class="bi bi-paperclip me-1"></i>Attachments (Not Executed):</strong> ${App.escapeHtml(a.attachment_names.join(', '))}
               </div>`
            : '';

        const scanRef = a.scan_ref || '';
        const reportBtn = scanRef
            ? `<a href="index.php?from_detection=${encodeURIComponent(scanRef)}#report-section" class="btn btn-sm btn-danger fw-semibold">
                    <i class="bi bi-flag-fill me-1"></i>REPORT THIS SUSPICIOUS ACTIVITY
               </a>`
            : '';

        const autoReportedHtml = inc
            ? `<div class="mt-2 p-2 rounded d-flex align-items-center justify-content-between flex-wrap gap-2" style="background-color: #FFF5F5; border: 1px solid #F5B8B8;">
                    <span class="small fw-semibold text-danger">
                        <i class="bi bi-broadcast me-1"></i>Auto-reported to SOC Console! Case ID: <code class="fw-bold">${App.escapeHtml(inc.reference_id)}</code>
                    </span>
                    <a href="track.php?ref=${encodeURIComponent(inc.reference_id)}" class="btn btn-sm btn-outline-danger py-0 px-2" style="font-size: 0.75rem;">
                        Track Docket <i class="bi bi-arrow-right"></i>
                    </a>
               </div>`
            : '';

        box.className = `verifier-result-box ${cssState}`;
        box.style.display = 'block';
        box.innerHTML = `
            <div class="d-flex align-items-start gap-3">
                <div>${iconHtml}</div>
                <div class="flex-grow-1">
                    <div class="d-flex align-items-center justify-content-between flex-wrap gap-2 mb-1">
                        <h6 class="fw-bold mb-0">${App.escapeHtml(a.headline)}</h6>
                        <div class="d-flex align-items-center gap-1">
                            ${a.ai_powered ? `<span class="badge bg-dark text-white"><i class="bi bi-stars me-1 text-warning"></i>Gemini AI</span>` : ''}
                            <span class="badge ${badgeClass}">${badgeLabel}</span>
                        </div>
                    </div>
                    ${a.sender_email ? `<div class="small text-secondary mb-2 font-monospace">From: ${App.escapeHtml(a.sender_name ? `${a.sender_name} <${a.sender_email}>` : a.sender_email)}${a.impersonated_brand ? ` &bull; Impersonating: <strong class="text-danger">${App.escapeHtml(a.impersonated_brand)}</strong>` : ''}</div>` : ''}
                    ${authBadges}
                    <div class="small mb-2">${flagsHtml}</div>
                    ${urlsHtml}
                    ${attachHtml}
                    <div class="pt-2 border-top border-opacity-25 small mt-2 d-flex flex-wrap justify-content-between align-items-center gap-2">
                        <div><strong>Recommended Action:</strong> ${App.escapeHtml(a.guidance)}</div>
                        ${reportBtn}
                    </div>
                    ${autoReportedHtml}
                </div>
            </div>
        `;
    },

    bindAutoScan(fieldIds, targetBoxId, autoReportCheckboxId = null) {
        const trigger = () => {
            clearTimeout(this.debounceTimer);
            this.debounceTimer = setTimeout(async () => {
                const senderEmail = document.getElementById(fieldIds.senderEmail)?.value.trim() || '';
                const subject     = document.getElementById(fieldIds.subject)?.value.trim() || '';
                const body        = document.getElementById(fieldIds.body)?.value.trim() || '';
                const rawEml      = document.getElementById(fieldIds.rawEml)?.value.trim() || '';

                if (!senderEmail && !subject && !body && !rawEml) return;
                if ((senderEmail + subject + body + rawEml).length < 15) return;

                try {
                    const data = await this.analyze({
                        sender_email: senderEmail,
                        subject: subject,
                        body: body,
                        raw_eml: rawEml,
                        auto_report: 0,
                        save_history: 0 // Live keystroke preview doesn't spam history until user clicks Scan
                    });
                    if (data.success) {
                        this.renderVerdictBox(targetBoxId, data);
                    }
                } catch (err) {
                    console.error('Auto email scan failed:', err);
                }
            }, 550);
        };

        [...new Set(Object.values(fieldIds).filter(Boolean))].forEach(id => {
            const el = document.getElementById(id);
            if (el) {
                el.addEventListener('input', trigger);
                el.addEventListener('paste', () => setTimeout(trigger, 60));
            }
        });
    },

    initGuardPage() {
        const feedEl = document.getElementById('inbox-auto-feed');
        if (!feedEl) return;

        this.bindAutoScan(
            {
                senderEmail: 'eg-sender-email',
                subject: 'eg-subject',
                body: 'eg-body',
                rawEml: 'eg-raw-eml'
            },
            'eg-manual-result',
            'eg-auto-report-toggle'
        );

        const fileInput = document.getElementById('eg-eml-file');
        const dropZone = document.getElementById('eg-drop-zone');

        const handleFile = (file) => {
            if (!file) return;
            const reader = new FileReader();
            reader.onload = async (e) => {
                const content = String(e.target?.result || '');
                const rawBox = document.getElementById('eg-raw-eml');
                if (rawBox) rawBox.value = content;
                await this.runManualScan();
            };
            reader.readAsText(file);
        };

        fileInput?.addEventListener('change', (e) => handleFile(e.target.files?.[0]));
        if (dropZone) {
            dropZone.addEventListener('dragover', (e) => { e.preventDefault(); dropZone.classList.add('border-primary', 'bg-light'); });
            dropZone.addEventListener('dragleave', () => { dropZone.classList.remove('border-primary', 'bg-light'); });
            dropZone.addEventListener('drop', (e) => {
                e.preventDefault();
                dropZone.classList.remove('border-primary', 'bg-light');
                handleFile(e.dataTransfer?.files?.[0]);
            });
        }

        this.loadIntegrationStatus();
        this.loadSavedEmailHistory();
    },

    toggleAppPassVisibility(btn) {
        const inp = document.getElementById('imap-app-pass');
        if (!inp) return;
        const show = inp.type === 'password';
        inp.type = show ? 'text' : 'password';
        if (btn) btn.innerHTML = show ? '<i class="bi bi-eye-slash"></i>' : '<i class="bi bi-eye"></i>';
    },

    updateAppPassCounter() {
        const inp = document.getElementById('imap-app-pass');
        const badge = document.getElementById('imap-letter-counter');
        if (!inp || !badge) return;
        const cleaned = (inp.value || '').replace(/[\s\-\u00A0]+/g, '');
        if (!cleaned) {
            badge.className = 'text-muted fw-normal';
            badge.textContent = '(16 letters)';
            return;
        }
        const lettersOnly = /^[a-z]+$/i.test(cleaned);
        if (lettersOnly && cleaned.length === 16) {
            badge.className = 'text-success fw-semibold';
            badge.textContent = '(16/16 letters OK)';
        } else if (lettersOnly) {
            badge.className = 'text-danger fw-semibold';
            badge.textContent = `(${cleaned.length}/16 letters — need 16)`;
        } else {
            badge.className = 'text-warning fw-semibold';
            badge.textContent = '(Use 16-letter App Password)';
        }
    },

    async connectMailbox(e) {
        e.preventDefault();
        const email = document.getElementById('imap-email')?.value.trim() || '';
        const appPassword = document.getElementById('imap-app-pass')?.value.trim() || '';
        let imapHost = document.getElementById('imap-host')?.value.trim() || '';
        if (/^(auto|auto-detect|auto-detected|autodetect|default)$/i.test(imapHost)) {
            imapHost = '';
        }
        const msgEl = document.getElementById('eg-imap-msg');
        const btn = document.getElementById('btn-imap-submit');
        if (!email || !appPassword) return;

        btn.disabled = true;
        btn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span>Connecting...';
        try {
            const data = await App.postJson('api/gmail_oauth.php', {
                action: 'connect_imap',
                email,
                app_password: appPassword,
                imap_host: imapHost
            });
            if (msgEl) {
                if (data.success) {
                    msgEl.className = 'small text-success fw-semibold';
                    msgEl.textContent = data.message;
                } else {
                    msgEl.className = 'small text-danger fw-semibold';
                    msgEl.innerHTML = App.escapeHtml(data.error || 'Connection failed.') +
                        (data.needs_app_password
                            ? ' <a href="https://myaccount.google.com/apppasswords" target="_blank" rel="noopener noreferrer" class="btn btn-sm btn-outline-danger py-0 px-2 ms-1">Open Google App Passwords &rarr;</a>'
                            : '');
                }
            }
            if (data.success) {
                document.getElementById('imap-app-pass').value = '';
                await this.loadIntegrationStatus();
                await this.scanConnectedGmail();
            }
        } catch (err) {
            if (msgEl) {
                msgEl.className = 'small text-danger fw-semibold';
                msgEl.textContent = 'Could not reach mailbox connection endpoint.';
            }
        } finally {
            btn.disabled = false;
            btn.innerHTML = '<i class="bi bi-plug me-1"></i>Connect &amp; Sync';
        }
    },

    async loadIntegrationStatus() {
        try {
            const res = await fetch('api/gmail_oauth.php?action=status');
            const st = await res.json();
            if (!st.success) return;

            this.oauthConfigured = Boolean(st.oauth_configured);
            this.gmailConnected = Boolean(st.gmail_connected);

            const gmailBadge = document.getElementById('eg-gmail-badge');
            const connectBtn = document.getElementById('btn-connect-gmail');
            const imapBtn    = document.getElementById('btn-open-imap');
            const imapPanel  = document.getElementById('eg-imap-panel');
            const discBtn    = document.getElementById('btn-disconnect-gmail');
            const controls   = document.getElementById('eg-gmail-controls');

            if (gmailBadge) {
                if (st.gmail_connected) {
                    gmailBadge.className = 'badge bg-success';
                    gmailBadge.textContent = `Connected: ${st.gmail_address}`;
                } else {
                    gmailBadge.className = 'badge bg-secondary';
                    gmailBadge.textContent = 'Optional: Connect Mailbox';
                }
            }

            if (st.gmail_connected) {
                connectBtn?.classList.add('d-none');
                imapBtn?.classList.add('d-none');
                imapPanel?.classList.remove('show');
                discBtn?.classList.remove('d-none');
                controls?.classList.remove('d-none');
            } else {
                // Only display Google OAuth button if Admin pre-configured OAuth keys
                connectBtn?.classList.toggle('d-none', !this.oauthConfigured);
                imapBtn?.classList.remove('d-none');
                discBtn?.classList.add('d-none');
                controls?.classList.add('d-none');
            }
        } catch (err) {
            console.error('Failed to load mailbox status:', err);
        }
    },

    async loadSavedEmailHistory() {
        try {
            const res = await fetch('api/gmail_scan.php?action=history&limit=15');
            const data = await res.json();
            if (!data.success || !Array.isArray(data.data) || data.data.length === 0) return;

            data.data.reverse().forEach(row => {
                const findings = (() => { try { return JSON.parse(row.findings_json || '[]'); } catch { return []; } })();
                const urls = (() => { try { return JSON.parse(row.extracted_urls_json || '[]'); } catch { return []; } })();
                this.pushInboxItem({
                    gmail_msg_id: row.gmail_msg_id || ('hist_' + row.id),
                    email: {
                        sender_name: row.sender_name || '',
                        sender_email: row.sender_email || '',
                        subject: row.subject || '(No Subject)',
                        received_at: row.received_at || row.scanned_at,
                        body: ''
                    },
                    analysis: {
                        verdict: row.verdict,
                        risk_score: row.risk_score,
                        risk_level: row.risk_level,
                        sender_name: row.sender_name,
                        sender_email: row.sender_email,
                        reply_to: row.reply_to,
                        subject: row.subject,
                        received_at: row.received_at || row.scanned_at,
                        auth: { spf: row.auth_spf, dkim: row.auth_dkim, dmarc: row.auth_dmarc },
                        attachment_names: row.attachment_names ? row.attachment_names.split(', ').filter(Boolean) : [],
                        extracted_urls: urls,
                        red_flags: findings,
                        guidance: 'Review sender domain, authentication checks, and links before acting.'
                    },
                    auto_incident: row.incident_ref ? { reference_id: row.incident_ref } : null
                }, true);
            });
        } catch (e) {
            console.warn('Could not load saved email scan history:', e);
        }
    },

    async saveApiConfig(e) {
        e.preventDefault();
        const msgEl = document.getElementById('eg-config-save-msg');
        const payload = {
            action: 'save_config',
            google_client_id: document.getElementById('cfg-google-client-id')?.value.trim() || '',
            google_client_secret: document.getElementById('cfg-google-client-secret')?.value.trim() || '',
            gemini_api_key: document.getElementById('cfg-gemini-key')?.value.trim() || '',
            virustotal_api_key: document.getElementById('cfg-vt-key')?.value.trim() || '',
            safe_browsing_api_key: document.getElementById('cfg-gsb-key')?.value.trim() || '',
            gmail_pubsub_topic: document.getElementById('cfg-pubsub-topic')?.value.trim() || ''
        };

        try {
            const data = await App.postJson('api/gmail_oauth.php', payload);
            if (msgEl) {
                msgEl.className = data.success ? 'small text-success fw-semibold' : 'small text-danger';
                msgEl.textContent = data.success ? data.message : (data.error || 'Save failed.');
            }
            await this.loadIntegrationStatus();
        } catch (err) {
            if (msgEl) {
                msgEl.className = 'small text-danger';
                msgEl.textContent = 'Network error saving configuration.';
            }
        }
    },

    getGmailFilterParams() {
        return {
            date_from: document.getElementById('gm-date-from')?.value || '',
            date_to: document.getElementById('gm-date-to')?.value || '',
            sender: document.getElementById('gm-sender')?.value.trim() || '',
            limit: document.getElementById('gm-limit')?.value || '8',
            unread: document.getElementById('gm-unread')?.checked ? '1' : '0',
            auto_report: document.getElementById('eg-auto-report-toggle')?.checked ? '1' : '0'
        };
    },

    async listGmailMessages(pageToken = '') {
        const prog = document.getElementById('gm-scan-progress');
        const progTxt = document.getElementById('gm-progress-text');
        const picker = document.getElementById('gm-message-picker');
        prog?.classList.remove('d-none');
        if (progTxt) progTxt.textContent = 'Listing matching Gmail messages...';

        try {
            const p = new URLSearchParams({ action: 'list', ...this.getGmailFilterParams(), page_token: pageToken });
            const res = await fetch(`api/gmail_scan.php?${p.toString()}`);
            const data = await res.json();
            if (!data.success) {
                alert(data.error || 'Could not list Gmail messages.');
                return;
            }
            this.nextPageToken = data.next_page_token || null;
            document.getElementById('btn-next-gmail-page')?.classList.toggle('d-none', !this.nextPageToken);

            picker.classList.remove('d-none');
            if (!data.messages.length) {
                picker.innerHTML = '<div class="small text-secondary">No inbox messages matched your filters.</div>';
                return;
            }
            picker.innerHTML = `
                <div class="d-flex justify-content-between align-items-center mb-2 small fw-bold">
                    <span>Select emails to scan (Query: <code>${App.escapeHtml(data.query)}</code>)</span>
                    <button type="button" class="btn btn-sm btn-link p-0" onclick="EmailGuard.toggleAllSelect()">Toggle All</button>
                </div>
                ${data.messages.map(m => `
                    <div class="form-check py-1 border-bottom">
                        <input class="form-check-input gm-msg-chk" type="checkbox" value="${App.escapeHtml(m.gmail_msg_id)}" id="chk-${App.escapeHtml(m.gmail_msg_id)}" onchange="EmailGuard.updateSelectedCount()">
                        <label class="form-check-label small d-block" for="chk-${App.escapeHtml(m.gmail_msg_id)}">
                            <strong>${App.escapeHtml(m.subject)}</strong>
                            <span class="text-secondary ms-1">&mdash; ${App.escapeHtml(m.from)}</span>
                            <div class="text-muted text-truncate" style="font-size:0.75rem;">${App.escapeHtml(m.snippet)}</div>
                        </label>
                    </div>
                `).join('')}
            `;
            this.updateSelectedCount();
        } catch (err) {
            alert('Error listing Gmail inbox.');
        } finally {
            prog?.classList.add('d-none');
        }
    },

    toggleAllSelect() {
        const chks = document.querySelectorAll('.gm-msg-chk');
        const allChecked = Array.from(chks).every(c => c.checked);
        chks.forEach(c => { c.checked = !allChecked; });
        this.updateSelectedCount();
    },

    updateSelectedCount() {
        const count = document.querySelectorAll('.gm-msg-chk:checked').length;
        const btn = document.getElementById('btn-scan-selected-gmail');
        const cntEl = document.getElementById('gm-selected-count');
        if (cntEl) cntEl.textContent = count;
        btn?.classList.toggle('d-none', count === 0);
    },

    loadNextGmailPage() {
        if (this.nextPageToken) {
            this.listGmailMessages(this.nextPageToken);
        }
    },

    async scanSelectedGmail() {
        const ids = Array.from(document.querySelectorAll('.gm-msg-chk:checked')).map(c => c.value);
        if (!ids.length) return;
        await this.executeGmailScan({ action: 'scan', message_ids: ids, ...this.getGmailFilterParams() });
    },

    async scanConnectedGmail() {
        await this.executeGmailScan({ action: 'scan', ...this.getGmailFilterParams() });
    },

    async executeGmailScan(payload) {
        const prog = document.getElementById('gm-scan-progress');
        const progTxt = document.getElementById('gm-progress-text');
        prog?.classList.remove('d-none');
        if (progTxt) progTxt.textContent = 'Fetching Gmail messages and running central fraud engine...';

        try {
            const data = await App.postJson('api/gmail_scan.php', payload);
            if (!data.success) {
                alert(data.error || 'Gmail scan failed.');
                return;
            }
            this.nextPageToken = data.next_page_token || null;
            document.getElementById('btn-next-gmail-page')?.classList.toggle('d-none', !this.nextPageToken);

            (data.results || []).reverse().forEach(item => {
                if (!this.seenGmailIds.has(item.gmail_msg_id)) {
                    this.seenGmailIds.add(item.gmail_msg_id);
                    this.pushInboxItem(item);
                }
            });
            App.showToast('GMAIL SCAN COMPLETE', `Analyzed ${data.scanned} email(s) from ${data.gmail_address}.`, 'success');
        } catch (err) {
            alert('Error scanning Gmail inbox.');
        } finally {
            prog?.classList.add('d-none');
        }
    },

    async enableWatch() {
        const topic = document.getElementById('cfg-pubsub-topic')?.value.trim() || '';
        const res = await App.postJson('api/gmail_watch.php', { action: 'register_watch', pubsub_topic: topic });
        alert(res.success ? res.message : (res.error || 'Could not enable Pub/Sub watch.'));
        this.loadIntegrationStatus();
    },

    async enablePolling() {
        const res = await App.postJson('api/gmail_watch.php', { action: 'enable_polling', polling_interval_sec: 300 });
        alert(res.success ? res.message : (res.error || 'Could not enable polling fallback.'));
        this.loadIntegrationStatus();
    },

    async stopWatch() {
        const res = await App.postJson('api/gmail_watch.php', { action: 'stop_watch' });
        alert(res.success ? res.message : (res.error || 'Could not stop monitoring.'));
        this.loadIntegrationStatus();
    },

    async runManualScan() {
        const senderEmail = document.getElementById('eg-sender-email')?.value.trim() || '';
        const subject     = document.getElementById('eg-subject')?.value.trim() || '';
        const body        = document.getElementById('eg-body')?.value.trim() || '';
        const rawEml      = document.getElementById('eg-raw-eml')?.value.trim() || '';
        const autoReport  = Boolean(document.getElementById('eg-auto-report-toggle')?.checked);

        if (!senderEmail && !subject && !body && !rawEml) {
            alert('Paste an email, upload a .eml file, or enter sender/subject/body to scan.');
            return;
        }

        const data = await this.analyze({
            sender_email: senderEmail,
            subject: subject,
            body: body,
            raw_eml: rawEml,
            auto_report: autoReport ? 1 : 0,
            save_history: 1
        });
        if (data.success) {
            this.renderVerdictBox('eg-manual-result', data);
            this.pushInboxItem({
                gmail_msg_id: data.analysis.scan_ref || ('manual_' + Date.now()),
                email: {
                    sender_name: data.analysis.sender_name,
                    sender_email: data.analysis.sender_email || senderEmail || 'Manual Input',
                    subject: data.analysis.subject || subject || '(No Subject)',
                    received_at: data.analysis.received_at,
                    body: body
                },
                analysis: data.analysis,
                auto_incident: data.auto_incident
            });
        } else {
            alert(data.error || 'Analysis failed.');
        }
    },

    toggleInboxMonitor() {
        if (this.isMonitoring) {
            this.stopInboxMonitor();
        } else {
            this.startInboxMonitor();
        }
    },

    startInboxMonitor() {
        if (this.isMonitoring) return;
        this.isMonitoring = true;
        const btn = document.getElementById('btn-toggle-monitor');
        if (btn) {
            btn.innerHTML = '<i class="bi bi-pause-fill me-1"></i>Pause Demo Feed';
            btn.className = 'btn btn-sm btn-outline-success';
        }
        this.fetchIncomingEmail();
        this.monitorTimer = setInterval(() => this.fetchIncomingEmail(), this.pollMs);
    },

    stopInboxMonitor() {
        this.isMonitoring = false;
        clearInterval(this.monitorTimer);
        const btn = document.getElementById('btn-toggle-monitor');
        if (btn) {
            btn.innerHTML = '<i class="bi bi-play-fill me-1"></i>Start Demo Feed';
            btn.className = 'btn btn-sm btn-outline-secondary';
        }
    },

    async fetchIncomingEmail(forceIdx = null) {
        const autoReport = document.getElementById('eg-auto-report-toggle')?.checked ? '1' : '0';
        const idx = forceIdx !== null ? forceIdx : (this.sampleCounter++ % 6);

        try {
            const res = await fetch(`api/analyze_email.php?action=simulate_incoming&idx=${idx}&auto_report=${autoReport}`);
            const data = await res.json();
            if (!data.success) return;
            this.pushInboxItem(data);
        } catch (err) {
            console.error('Incoming email check failed:', err);
        }
    },

    setFeedFilter(level, btnEl) {
        this.feedFilter = level;
        btnEl?.parentElement?.querySelectorAll('button').forEach(b => b.classList.remove('active'));
        btnEl?.classList.add('active');
        this.renderFeed();
    },

    pushInboxItem(data, skipToast = false) {
        const a = data.analysis;
        this.stats.scanned++;
        if (a.risk_level === 'Critical' || a.risk_level === 'High') this.stats.fraud++;
        else if (a.risk_level === 'Medium') this.stats.suspicious++;
        else this.stats.safe++;

        const sEl = document.getElementById('eg-kpi-scanned');
        if (sEl) {
            sEl.textContent = this.stats.scanned;
            document.getElementById('eg-kpi-fraud').textContent = this.stats.fraud;
            document.getElementById('eg-kpi-suspicious').textContent = this.stats.suspicious;
            document.getElementById('eg-kpi-safe').textContent = this.stats.safe;
        }

        this.feedItems.unshift(data);
        if (this.feedItems.length > 30) this.feedItems.pop();
        this.renderFeed();

        if (!skipToast && (a.risk_level === 'Critical' || a.risk_level === 'High')) {
            const alertBanner = document.getElementById('eg-live-fraud-banner');
            const alertText = document.getElementById('eg-live-fraud-banner-text');
            if (alertBanner && alertText) {
                alertBanner.classList.remove('d-none');
                alertText.innerHTML = `<strong>HIGH/CRITICAL RISK EMAIL:</strong> "${App.escapeHtml(data.email?.subject || '')}" (${a.risk_score}/100).`;
            }
            App.playAlertSound('critical');
        }
    },

    renderFeed() {
        const feedEl = document.getElementById('inbox-auto-feed');
        if (!feedEl) return;

        const filtered = this.feedItems.filter(it => {
            if (this.feedFilter === 'all') return true;
            return (it.analysis?.risk_level || 'Low') === this.feedFilter;
        });

        if (!filtered.length) {
            feedEl.innerHTML = `<div class="text-center text-secondary py-5 small">No scanned emails match the selected filter (${App.escapeHtml(this.feedFilter)}).</div>`;
            return;
        }

        feedEl.innerHTML = filtered.map((data, idx) => {
            const a = data.analysis;
            const email = data.email || {};
            const inc = data.auto_incident;
            const lvl = a.risk_level || 'Low';
            const isDanger = (lvl === 'Critical' || lvl === 'High');
            const isSusp = (lvl === 'Medium');
            const isUnverified = (lvl === 'Unverified' || lvl === 'Inconclusive');
            const cardBorder = isDanger ? '#C74646' : (isSusp ? '#D99027' : (isUnverified ? '#CBD5E1' : '#B8DACB'));
            const cardBg = isDanger ? '#FDF5F5' : (isSusp ? '#FFFBF2' : (isUnverified ? '#F8FAFC' : '#F6FBF8'));

            const realIdx = this.feedItems.indexOf(data);
            return `
                <div class="p-3 rounded mb-2" style="border: 1px solid ${cardBorder}; background-color: ${cardBg};">
                    <div class="d-flex justify-content-between align-items-start flex-wrap gap-2 mb-1">
                        <div class="small">
                            <strong style="color: var(--fg-navy-primary);">${App.escapeHtml(email.sender_name || 'Sender')}</strong>
                            <span class="font-monospace text-secondary ms-1">&lt;${App.escapeHtml(email.sender_email || '')}&gt;</span>
                        </div>
                        <div class="d-flex align-items-center gap-1">
                            ${App.getRiskLevelBadge(lvl)}
                            <span class="badge bg-white text-dark border">${a.risk_score}/100</span>
                        </div>
                    </div>
                    <div class="fw-bold mb-1" style="color: #142B3B;">${App.escapeHtml(email.subject || '(No Subject)')}</div>
                    <div class="small text-secondary mb-2">${App.escapeHtml((a.red_flags || [])[0] || a.summary || 'Low risk according to automated checks.')}</div>
                    <div class="d-flex justify-content-between align-items-center flex-wrap gap-2 small">
                        <span class="text-secondary">${App.escapeHtml(email.received_at || '')}</span>
                        <div class="d-flex gap-1">
                            ${inc ? `<a href="track.php?ref=${encodeURIComponent(inc.reference_id)}" class="badge bg-danger text-decoration-none">${App.escapeHtml(inc.reference_id)}</a>` : ''}
                            <button type="button" class="btn btn-sm btn-outline-primary py-0 px-2" onclick="EmailGuard.openReportModal(${realIdx})">
                                <i class="bi bi-file-text me-1"></i>Inspect Report
                            </button>
                            ${a.scan_ref ? `<a href="index.php?from_detection=${encodeURIComponent(a.scan_ref)}#report-section" class="btn btn-sm btn-outline-danger py-0 px-2">Report</a>` : ''}
                        </div>
                    </div>
                </div>
            `;
        }).join('');
    },

    openReportModal(idx) {
        const item = this.feedItems[idx];
        if (!item) return;
        const a = item.analysis;
        const email = item.email || {};
        const auth = a.auth || {};

        document.getElementById('em-modal-risk').innerHTML = App.getRiskLevelBadge(a.risk_level);
        document.getElementById('em-modal-ref').textContent = a.scan_ref || 'Email Scan';
        document.getElementById('em-modal-subject').textContent = email.subject || a.subject || '(No Subject)';

        const repBtn = document.getElementById('em-modal-report-btn');
        if (a.scan_ref) {
            repBtn.href = `index.php?from_detection=${encodeURIComponent(a.scan_ref)}#report-section`;
            repBtn.classList.remove('d-none');
        } else {
            repBtn.href = `index.php#report-section`;
        }

        const flagsHtml = (a.red_flags || []).map(f => `<li class="mb-1">${App.escapeHtml(f)}</li>`).join('') || '<li>No warning signs triggered.</li>';
        const urlsHtml = (a.extracted_urls || []).map(u => `<div class="font-monospace small text-break">${App.escapeHtml(u)}</div>`).join('') || '<span class="text-secondary small">No URLs extracted.</span>';

        document.getElementById('em-modal-body').innerHTML = `
            <div class="p-3 rounded border mb-3" style="background-color:#F8FAFB;">
                <div class="small"><strong>From:</strong> ${App.escapeHtml(email.sender_name || '')} &lt;${App.escapeHtml(email.sender_email || '')}&gt;</div>
                <div class="small"><strong>Reply-To:</strong> ${App.escapeHtml(a.reply_to || 'Same as From')}</div>
                <div class="small"><strong>Received:</strong> ${App.escapeHtml(email.received_at || a.received_at || '')}</div>
                <div class="small mt-1"><strong>Auth Headers:</strong> SPF=${App.escapeHtml(auth.spf || 'n/a')} &bull; DKIM=${App.escapeHtml(auth.dkim || 'n/a')} &bull; DMARC=${App.escapeHtml(auth.dmarc || 'n/a')}</div>
                <div class="small text-muted mt-1"><i class="bi bi-info-circle me-1"></i>Note: Passing SPF/DKIM/DMARC does not guarantee safety.</div>
            </div>
            <h6 class="fw-bold small text-uppercase">Detected Warning Signs</h6>
            <ul class="small mb-3">${flagsHtml}</ul>
            <h6 class="fw-bold small text-uppercase">Extracted Links (Not Opened)</h6>
            <div class="p-2 rounded border bg-light mb-3">${urlsHtml}</div>
            <div class="p-3 rounded border bg-white small">
                <strong>Recommended Action:</strong> ${App.escapeHtml(a.guidance || '')}
            </div>
        `;

        new bootstrap.Modal(document.getElementById('modal-email-report')).show();
    }
};

document.addEventListener('DOMContentLoaded', () => {
    EmailGuard.initGuardPage();
});
