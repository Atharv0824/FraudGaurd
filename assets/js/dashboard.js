/**
 * FraudGuard - Live SOC Dashboard Controller
 * Real-time 3s polling, Chart.js updates, modals, and CSV exports
 */

class DashboardController {
    constructor() {
        this.pollInterval = 3000; // 3 seconds real-time poll
        this.pollTimer = null;
        this.lastMaxId = 0;
        this.isStreaming = true;
        this.charts = {
            trend: null,
            category: null
        };

        this.init();
    }

    async init() {
        this.bindEvents();
        await this.loadInitialData();
        await this.loadCharts();
        this.startStreaming();
        if (document.getElementById('admin-workflow-section')) {
            this.bindWorkflowEvents();
            await this.refreshWorkflowData();
        }
    }

    bindEvents() {
        // Search & Filters
        document.getElementById('filter-search')?.addEventListener('input', this.debounce(() => this.reloadTable(), 300));
        document.getElementById('filter-category')?.addEventListener('change', () => this.reloadTable());
        document.getElementById('filter-severity')?.addEventListener('change', () => this.reloadTable());
        document.getElementById('filter-status')?.addEventListener('change', () => this.reloadTable());

        // Stream Pause/Resume Toggle
        const streamToggle = document.getElementById('toggle-stream-btn');
        if (streamToggle) {
            streamToggle.addEventListener('click', () => {
                this.isStreaming = !this.isStreaming;
                if (this.isStreaming) {
                    this.startStreaming();
                    streamToggle.innerHTML = '<i class="bi bi-pause-fill me-1"></i>Pause Stream';
                    streamToggle.className = 'btn btn-sm btn-outline-success';
                    document.getElementById('stream-beacon')?.classList.remove('bg-secondary');
                    document.getElementById('stream-beacon')?.classList.add('bg-success');
                    document.getElementById('stream-status-text').textContent = 'Live Feed Active (3s Polling)';
                } else {
                    clearInterval(this.pollTimer);
                    streamToggle.innerHTML = '<i class="bi bi-play-fill me-1"></i>Resume Stream';
                    streamToggle.className = 'btn btn-sm btn-outline-warning';
                    document.getElementById('stream-beacon')?.classList.remove('bg-success');
                    document.getElementById('stream-beacon')?.classList.add('bg-secondary');
                    document.getElementById('stream-status-text').textContent = 'Stream Paused';
                }
            });
        }

        // Audio Toggle
        const audioToggle = document.getElementById('toggle-audio-btn');
        if (audioToggle) {
            audioToggle.addEventListener('click', () => {
                App.audioEnabled = !App.audioEnabled;
                audioToggle.innerHTML = App.audioEnabled 
                    ? '<i class="bi bi-volume-up-fill me-1"></i>Alarm On' 
                    : '<i class="bi bi-volume-mute-fill me-1"></i>Alarm Muted';
                audioToggle.className = App.audioEnabled ? 'btn btn-sm btn-outline-secondary' : 'btn btn-sm btn-outline-danger';
            });
        }

        // Triage Form Submit
        document.getElementById('form-triage')?.addEventListener('submit', (e) => this.handleTriageSubmit(e));

        // Quick Note Form Submit
        document.getElementById('form-add-note')?.addEventListener('submit', (e) => this.handleAddNoteSubmit(e));

        // Export CSV
        document.getElementById('btn-export-csv')?.addEventListener('click', () => this.exportTableToCSV());
    }

    async loadInitialData() {
        await this.reloadTable();
        await this.refreshKPIs();
    }

    async refreshKPIs() {
        try {
            const res = await fetch('api/stats.php');
            const data = await res.json();
            if (data.success) {
                const s = data.summary;
                document.getElementById('kpi-total').textContent = s.total_incidents.toLocaleString('en-IN');
                document.getElementById('kpi-active').textContent = s.active_incidents.toLocaleString('en-IN');
                document.getElementById('kpi-critical').textContent = s.critical_active.toLocaleString('en-IN');
                document.getElementById('kpi-loss').textContent = App.formatCurrency(s.total_loss, 'INR');

                if (s.critical_active > 0) {
                    document.getElementById('stream-beacon')?.classList.add('critical');
                } else {
                    document.getElementById('stream-beacon')?.classList.remove('critical');
                }
            }
        } catch (e) {
            console.error('Failed to load KPIs:', e);
        }
    }

    async reloadTable() {
        const search = document.getElementById('filter-search')?.value || '';
        const category = document.getElementById('filter-category')?.value || '';
        const severity = document.getElementById('filter-severity')?.value || '';
        const status = document.getElementById('filter-status')?.value || '';

        const params = new URLSearchParams({ search, category, severity, status, limit: 50 });
        const tbody = document.getElementById('incidents-table-body');
        if (!tbody) return;

        try {
            const res = await fetch(`api/incidents.php?${params.toString()}`);
            const data = await res.json();

            if (data.success) {
                tbody.innerHTML = '';
                if (data.data.length === 0) {
                    tbody.innerHTML = `<tr><td colspan="8" class="text-center py-5 text-secondary"><i class="bi bi-inbox me-2"></i>No incidents match the active search or filters.</td></tr>`;
                    return;
                }

                data.data.forEach(inc => {
                    if (inc.id > this.lastMaxId) {
                        this.lastMaxId = inc.id;
                    }
                    tbody.appendChild(this.createRowElement(inc));
                });
            }
        } catch (e) {
            console.error('Failed to reload table:', e);
        }
    }

    createRowElement(inc, isNew = false) {
        const tr = document.createElement('tr');
        tr.id = `incident-row-${inc.id}`;
        if (isNew) {
            tr.className = 'row-flash-new';
        }

        const catMeta = inc.category_meta || { label: inc.category, icon: 'bi-shield' };

        tr.innerHTML = `
            <td>
                <span class="font-monospace fw-bold" style="color: var(--fg-navy-primary); font-size: 0.88rem;">${inc.reference_id}</span>
                <div class="text-secondary small" style="font-size: 0.75rem;">${new Date(inc.created_at).toLocaleDateString('en-IN', { day:'2-digit', month:'short', year:'numeric' })}</div>
            </td>
            <td>
                <div class="fw-semibold" style="color: var(--fg-navy-primary); max-width: 320px;">${this.escapeHtml(inc.title)}</div>
                <div class="text-secondary small" style="font-size: 0.78rem;"><i class="bi ${catMeta.icon} me-1 text-primary"></i>${catMeta.label}</div>
            </td>
            <td>${App.getSeverityBadge(inc.severity)}</td>
            <td>${App.getRiskMeter(inc.risk_score)}</td>
            <td class="font-monospace text-end fw-bold" style="color: var(--fg-accent-green); font-size: 0.9rem;">${App.formatCurrency(inc.amount_lost, inc.currency || 'INR')}</td>
            <td>${App.getStatusBadge(inc.status)}</td>
            <td>
                <span class="small ${inc.assigned_investigator !== 'Unassigned' ? 'fw-semibold text-dark' : 'text-muted'}">
                    <i class="bi bi-person-badge me-1"></i>${this.escapeHtml(inc.assigned_investigator || 'Unassigned')}
                </span>
            </td>
            <td class="text-end">
                <button type="button" class="btn btn-sm btn-outline-secondary me-1 py-0 px-2" onclick="dashboard.openDetailModal(${inc.id})" title="Inspect Incident Dossier">
                    <i class="bi bi-eye"></i>
                </button>
                <button type="button" class="btn btn-sm btn-outline-primary py-0 px-2" onclick="dashboard.openTriageModal(${inc.id})" title="Triage Incident">
                    <i class="bi bi-pencil-square"></i>
                </button>
            </td>
        `;
        return tr;
    }

    startStreaming() {
        if (this.pollTimer) clearInterval(this.pollTimer);
        this.pollTimer = setInterval(() => this.pollStream(), this.pollInterval);
    }

    async pollStream() {
        if (!this.isStreaming) return;

        try {
            const res = await fetch(`api/stream.php?last_id=${this.lastMaxId}`);
            const data = await res.json();

            if (data.success && data.new_incidents_count > 0) {
                // Audio alert
                if (data.has_critical) {
                    App.playAlertSound('critical');
                } else {
                    App.playAlertSound('ping');
                }

                const tbody = document.getElementById('incidents-table-body');
                data.new_incidents.forEach(inc => {
                    if (inc.id > this.lastMaxId) {
                        this.lastMaxId = inc.id;
                    }

                    // Check if already in DOM
                    if (!document.getElementById(`incident-row-${inc.id}`)) {
                        const row = this.createRowElement(inc, true);
                        if (tbody.firstChild) {
                            tbody.insertBefore(row, tbody.firstChild);
                        } else {
                            tbody.appendChild(row);
                        }

                        // Fire Toast
                        App.showToast(
                            `NEW INCIDENT DETECTED (${inc.severity.toUpperCase()})`,
                            `[${inc.reference_id}] ${inc.title} — Exposure: ${App.formatCurrency(inc.amount_lost, 'INR')}`,
                            inc.severity === 'Critical' ? 'danger' : 'warning',
                            inc.reference_id
                        );
                    }
                });

                // Update metrics & charts
                this.refreshKPIs();
                this.updateChartsIncremental();
            }
        } catch (e) {
            console.warn('Real-time polling error:', e);
        }
    }

    async openDetailModal(id) {
        try {
            const res = await fetch(`api/incident_detail.php?id=${id}`);
            const json = await res.json();
            if (!json.success) return alert(json.error);

            const inc = json.data;
            document.getElementById('modal-detail-ref').textContent = inc.reference_id;
            document.getElementById('modal-detail-title').textContent = inc.title;
            document.getElementById('modal-detail-cat').innerHTML = `<i class="bi ${inc.category_meta.icon} me-1 text-primary"></i>${inc.category_meta.label}`;
            document.getElementById('modal-detail-sev').innerHTML = App.getSeverityBadge(inc.severity);
            document.getElementById('modal-detail-status').innerHTML = App.getStatusBadge(inc.status);
            document.getElementById('modal-detail-risk').innerHTML = App.getRiskMeter(inc.risk_score);
            document.getElementById('modal-detail-loss').textContent = App.formatCurrency(inc.amount_lost, inc.currency || 'INR');
            document.getElementById('modal-detail-date').textContent = new Date(inc.incident_date).toLocaleString('en-IN');
            document.getElementById('modal-detail-desc').textContent = inc.description;
            document.getElementById('modal-detail-suspect').textContent = inc.suspect_details || 'No digital indicators or suspect artifacts recorded.';
            document.getElementById('modal-detail-reporter').textContent = inc.is_anonymous ? 'Anonymous / Confidential Whistleblower' : `${inc.reporter_name || 'N/A'} (Email: ${inc.reporter_email || 'N/A'} | Phone: ${inc.reporter_phone || 'N/A'})`;
            document.getElementById('modal-detail-investigator').textContent = inc.assigned_investigator || 'Unassigned';
            document.getElementById('modal-detail-ip').textContent = inc.ip_address || '127.0.0.1';

            // Set hidden field for adding note
            document.getElementById('note-incident-id').value = inc.id;

            // Render Timeline
            const tlContainer = document.getElementById('modal-timeline-list');
            tlContainer.innerHTML = '';
            (inc.timeline || []).forEach(tl => {
                const li = document.createElement('li');
                li.className = 'timeline-item';
                li.innerHTML = `
                    <div class="timeline-dot ${tl.action_type}"></div>
                    <div class="d-flex justify-content-between align-items-center mb-1">
                        <strong class="small" style="color: var(--fg-navy-primary);">${this.escapeHtml(tl.author)}</strong>
                        <span class="text-secondary small" style="font-size: 0.75rem;">${new Date(tl.created_at).toLocaleString('en-IN')}</span>
                    </div>
                    <div class="small text-secondary">${this.escapeHtml(tl.note)}</div>
                `;
                tlContainer.appendChild(li);
            });

            const modal = new bootstrap.Modal(document.getElementById('modal-incident-detail'));
            modal.show();

        } catch (e) {
            console.error('Error opening detail modal:', e);
        }
    }

    async openTriageModal(id) {
        try {
            const res = await fetch(`api/incident_detail.php?id=${id}`);
            const json = await res.json();
            if (!json.success) return alert(json.error);

            const inc = json.data;
            document.getElementById('triage-incident-id').value = inc.id;
            document.getElementById('triage-ref-badge').textContent = inc.reference_id;
            document.getElementById('triage-incident-title').textContent = inc.title;
            document.getElementById('triage-status').value = inc.status;
            document.getElementById('triage-severity').value = inc.severity;
            document.getElementById('triage-investigator').value = inc.assigned_investigator !== 'Unassigned' ? inc.assigned_investigator : '';
            document.getElementById('triage-note').value = '';

            const modal = new bootstrap.Modal(document.getElementById('modal-triage'));
            modal.show();

        } catch (e) {
            console.error('Error opening triage modal:', e);
        }
    }

    async handleTriageSubmit(e) {
        e.preventDefault();
        const id = document.getElementById('triage-incident-id').value;
        const status = document.getElementById('triage-status').value;
        const severity = document.getElementById('triage-severity').value;
        const investigator = document.getElementById('triage-investigator').value;
        const note = document.getElementById('triage-note').value;
        const submitBtn = document.getElementById('btn-submit-triage');

        submitBtn.disabled = true;
        submitBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span>Saving...';

        try {
            const res = await fetch('api/update_status.php', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': this.getAdminCsrf() },
                body: JSON.stringify({
                    id,
                    status,
                    severity,
                    assigned_investigator: investigator,
                    note,
                    author: 'Lead SOC Analyst'
                })
            });

            const data = await res.json();
            if (data.success) {
                bootstrap.Modal.getInstance(document.getElementById('modal-triage'))?.hide();
                App.showToast('TRIAGE STATUS UPDATED', `Incident ${data.data.reference_id} status updated to ${status}.`, 'info');
                await Promise.all([this.reloadTable(), this.refreshKPIs(), this.refreshWorkflowData()]);
            } else {
                alert('Triage update failed: ' + data.error);
            }
        } catch (err) {
            console.error('Triage submit error:', err);
            alert('Failed to connect to triage API.');
        } finally {
            submitBtn.disabled = false;
            submitBtn.innerHTML = 'Save Updates';
        }
    }

    async handleAddNoteSubmit(e) {
        e.preventDefault();
        const incidentId = document.getElementById('note-incident-id').value;
        const note = document.getElementById('note-content').value;
        const author = document.getElementById('note-author').value || 'SOC Analyst';
        const submitBtn = document.getElementById('btn-submit-note');

        if (!note.trim()) return;

        submitBtn.disabled = true;
        submitBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span>';

        try {
            const res = await fetch('api/incident_notes.php', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': this.getAdminCsrf() },
                body: JSON.stringify({ incident_id: incidentId, author, note, action_type: 'NOTE_ADDED' })
            });

            const data = await res.json();
            if (data.success) {
                document.getElementById('note-content').value = '';
                const tlContainer = document.getElementById('modal-timeline-list');
                const li = document.createElement('li');
                li.className = 'timeline-item';
                li.innerHTML = `
                    <div class="timeline-dot NOTE_ADDED"></div>
                    <div class="d-flex justify-content-between align-items-center mb-1">
                        <strong class="small" style="color: var(--fg-navy-primary);">${this.escapeHtml(author)}</strong>
                        <span class="text-secondary small" style="font-size: 0.75rem;">Just now</span>
                    </div>
                    <div class="small text-secondary">${this.escapeHtml(note)}</div>
                `;
                tlContainer.appendChild(li);
            } else {
                alert('Failed to add note: ' + data.error);
            }
        } catch (err) {
            console.error('Note add error:', err);
        } finally {
            submitBtn.disabled = false;
            submitBtn.innerHTML = '<i class="bi bi-plus-circle me-1"></i>Add Finding';
        }
    }

    async loadCharts() {
        try {
            const res = await fetch('api/stats.php');
            const data = await res.json();
            if (!data.success) return;

            // Trend Chart
            const trendCtx = document.getElementById('chart-trend')?.getContext('2d');
            if (trendCtx) {
                const labels = data.charts.timeline.map(t => t.label);
                const counts = data.charts.timeline.map(t => t.count);

                this.charts.trend = new Chart(trendCtx, {
                    type: 'line',
                    data: {
                        labels: labels,
                        datasets: [{
                            label: 'Incidents Ingested',
                            data: counts,
                            borderColor: '#1E4055',
                            backgroundColor: 'rgba(30, 64, 85, 0.08)',
                            fill: true,
                            tension: 0.3,
                            borderWidth: 2.5,
                            pointBackgroundColor: '#2E7D62',
                            pointBorderColor: '#FFFFFF',
                            pointBorderWidth: 1.5,
                            pointRadius: 4.5
                        }]
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        plugins: {
                            legend: { display: false }
                        },
                        scales: {
                            y: {
                                beginAtZero: true,
                                ticks: { stepSize: 1, color: '#667580', font: { family: 'Inter', size: 11 } },
                                grid: { color: '#EBF0F3' }
                            },
                            x: {
                                ticks: { color: '#667580', font: { family: 'Inter', size: 11 } },
                                grid: { display: false }
                            }
                        }
                    }
                });
            }

            // Categories Donut Chart
            const catCtx = document.getElementById('chart-category')?.getContext('2d');
            if (catCtx) {
                const catLabels = data.charts.categories.map(c => c.label);
                const catCounts = data.charts.categories.map(c => c.count);

                this.charts.category = new Chart(catCtx, {
                    type: 'doughnut',
                    data: {
                        labels: catLabels,
                        datasets: [{
                            data: catCounts,
                            backgroundColor: [
                                '#C74646', '#D99027', '#1E4055', '#2E7D62', 
                                '#142B3B', '#5A7587', '#3B82F6', '#8E9EA8'
                            ],
                            borderWidth: 2,
                            borderColor: '#FFFFFF'
                        }]
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        plugins: {
                            legend: {
                                position: 'right',
                                labels: { color: '#24313A', boxWidth: 12, font: { family: 'Inter', size: 11 } }
                            }
                        },
                        cutout: '65%'
                    }
                });
            }

        } catch (e) {
            console.error('Failed to initialize charts:', e);
        }
    }

    async updateChartsIncremental() {
        try {
            const res = await fetch('api/stats.php');
            const data = await res.json();
            if (!data.success) return;

            if (this.charts.trend) {
                this.charts.trend.data.labels = data.charts.timeline.map(t => t.label);
                this.charts.trend.data.datasets[0].data = data.charts.timeline.map(t => t.count);
                this.charts.trend.update();
            }

            if (this.charts.category) {
                this.charts.category.data.labels = data.charts.categories.map(c => c.label);
                this.charts.category.data.datasets[0].data = data.charts.categories.map(c => c.count);
                this.charts.category.update();
            }
        } catch (e) {
            console.warn('Incremental chart update failed:', e);
        }
    }

    exportTableToCSV() {
        const rows = document.querySelectorAll('#incidents-table tr');
        let csv = [];
        for (let i = 0; i < rows.length; i++) {
            let row = [], cols = rows[i].querySelectorAll('td, th');
            for (let j = 0; j < cols.length - 1; j++) { // exclude actions column
                let data = cols[j].innerText.replace(/(\r\n|\n|\r)/gm, ' ').replace(/(\s\s+)/gm, ' ');
                data = data.replace(/"/g, '""');
                row.push('"' + data + '"');
            }
            csv.push(row.join(','));
        }
        const csvFile = new Blob([csv.join('\n')], { type: 'text/csv' });
        const downloadLink = document.createElement('a');
        downloadLink.download = `fraudguard-incidents-${new Date().toISOString().slice(0, 10)}.csv`;
        downloadLink.href = window.URL.createObjectURL(csvFile);
        downloadLink.style.display = 'none';
        document.body.appendChild(downloadLink);
        downloadLink.click();
        downloadLink.remove();
    }

    debounce(func, wait) {
        let timeout;
        return function (...args) {
            clearTimeout(timeout);
            timeout = setTimeout(() => func.apply(this, args), wait);
        };
    }

    escapeHtml(str) {
        if (!str) return '';
        return String(str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#039;');
    }

    bindWorkflowEvents() {
        document.getElementById('wf-req-search')?.addEventListener('input', this.debounce(() => this.loadAdminRequests(), 250));
        document.getElementById('wf-req-location')?.addEventListener('input', this.debounce(() => this.loadAdminRequests(), 250));
        document.getElementById('wf-req-category')?.addEventListener('change', () => this.loadAdminRequests());
        document.getElementById('wf-req-assignment')?.addEventListener('change', () => this.loadAdminRequests());
        document.getElementById('wf-req-status')?.addEventListener('change', () => this.loadAdminRequests());
        document.getElementById('wf-officer-search')?.addEventListener('input', this.debounce(() => this.loadAdminOfficers(), 250));
        document.getElementById('wf-citizen-search')?.addEventListener('input', this.debounce(() => this.loadAdminCitizens(), 250));

        const assignForm = document.getElementById('form-assign-officer');
        if (assignForm) {
            assignForm.addEventListener('submit', async (e) => {
                e.preventDefault();
                await this.submitOfficerAssignment();
            });
        }

        const createOfficerForm = document.getElementById('form-create-officer');
        if (createOfficerForm) {
            createOfficerForm.addEventListener('submit', async (e) => {
                e.preventDefault();
                await this.submitCreateOfficer();
            });
        }

        const settingsForm = document.getElementById('form-admin-settings');
        if (settingsForm) {
            settingsForm.addEventListener('submit', async (e) => {
                e.preventDefault();
                await this.saveAdminSettings();
            });
        }
    }

    getAdminCsrf() {
        return document.getElementById('admin-wf-csrf')?.value || '';
    }

    async refreshWorkflowData() {
        await Promise.all([
            this.loadAdminOverview(),
            this.loadAdminRequests(),
            this.loadAdminOfficers(),
            this.loadAdminCitizens(),
            this.loadAdminNotifications(),
            this.loadAdminSettings()
        ]);
    }

    async loadAdminOverview() {
        try {
            const res = await fetch('api/admin_management.php?action=overview');
            const data = await res.json();
            if (!data.success || !data.metrics) return;

            const m = data.metrics;
            const setText = (id, val) => {
                const el = document.getElementById(id);
                if (el) el.textContent = val;
            };
            setText('wf-kpi-citizens', m.total_citizens);
            setText('wf-kpi-officers', m.total_officers);
            setText('wf-kpi-new', m.new_requests);
            setText('wf-kpi-unassigned', m.unassigned_requests);
            setText('wf-kpi-assigned', m.assigned_requests);
            setText('wf-kpi-inprogress', m.in_progress_requests);
            setText('wf-kpi-pending', m.pending_requests);
            setText('wf-kpi-completed', m.completed_requests);
            setText('wf-kpi-overdue', m.overdue_requests);

            const badge = document.getElementById('wf-notif-badge');
            if (badge) {
                badge.textContent = m.unread_notifications;
                badge.classList.toggle('d-none', !m.unread_notifications);
            }

            const actEl = document.getElementById('wf-activity-list');
            if (actEl) {
                actEl.innerHTML = (data.recent_activity || []).map(a => `
                    <div class="border-bottom pb-2 mb-2 small">
                        <div class="d-flex justify-content-between">
                            <span class="fw-bold text-primary">${this.escapeHtml(a.reference_id || ('REQ-' + a.request_id))}</span>
                            <span class="text-muted" style="font-size:0.74rem;">${this.escapeHtml(a.created_at)}</span>
                        </div>
                        <div class="fw-semibold">${this.escapeHtml(a.updated_by_name)} (${this.escapeHtml(a.updated_by_role)}) &rarr; <span class="badge bg-light text-dark border">${this.escapeHtml(a.new_status)}</span></div>
                        <div class="text-secondary">${this.escapeHtml(a.remarks || a.request_title || '')}</div>
                    </div>
                `).join('') || '<div class="text-secondary small">No workflow activity recorded yet.</div>';
            }

            const auditEl = document.getElementById('wf-audit-list');
            if (auditEl) {
                auditEl.innerHTML = (data.audit_logs || []).map(a => `
                    <div class="border-bottom pb-2 mb-2 small">
                        <div class="d-flex justify-content-between">
                            <span class="fw-bold text-dark">${this.escapeHtml(a.action)}</span>
                            <span class="text-muted" style="font-size:0.72rem;">${this.escapeHtml(a.created_at)}</span>
                        </div>
                        <div class="text-secondary">${this.escapeHtml(a.admin_name)} &bull; <code>${this.escapeHtml(a.target_id || '')}</code></div>
                        <div class="text-muted" style="font-size:0.75rem;">${this.escapeHtml(a.note || '')}</div>
                    </div>
                `).join('') || '<div class="text-secondary small">No admin audit logs recorded yet.</div>';
            }
        } catch (err) {
            console.warn('Admin overview load failed:', err);
        }
    }

    async loadAdminRequests() {
        const tbody = document.getElementById('wf-requests-tbody');
        if (!tbody) return;
        const params = new URLSearchParams({
            action: 'requests',
            search: document.getElementById('wf-req-search')?.value || '',
            location: document.getElementById('wf-req-location')?.value || '',
            category: document.getElementById('wf-req-category')?.value || 'all',
            assignment: document.getElementById('wf-req-assignment')?.value || 'all',
            status: document.getElementById('wf-req-status')?.value || 'all'
        });

        try {
            const res = await fetch(`api/admin_management.php?${params.toString()}`);
            const data = await res.json();
            if (!data.success) return;

            tbody.innerHTML = (data.data || []).map(r => {
                const isClosed = r.status === 'Resolved' || r.status === 'False Positive';
                const overdueBadge = r.is_overdue ? '<span class="badge bg-danger ms-1">OVERDUE</span>' : '';
                const officerBlock = r.assigned_officer_id
                    ? `<div class="fw-semibold small">${this.escapeHtml(r.officer_name || r.assigned_investigator)}</div>
                       <div class="text-muted" style="font-size:0.75rem;">${this.escapeHtml(r.officer_code || '')} &bull; ${this.escapeHtml(r.assignment_status || 'assigned')}</div>`
                    : `<span class="badge bg-danger-subtle text-danger border border-danger-subtle">Unassigned</span>`;
                const btnLabel = r.assigned_officer_id ? 'Reassign' : 'Assign Officer';

                return `
                    <tr>
                        <td class="font-monospace fw-bold text-primary small">${this.escapeHtml(r.reference_id)}</td>
                        <td>
                            <div class="fw-semibold small" style="color:var(--fg-navy-primary);">${this.escapeHtml(r.title)}</div>
                            <div class="text-secondary" style="font-size:0.75rem;">${this.escapeHtml(r.category_label || r.category)} &bull; ${App.getSeverityBadge(r.severity)}</div>
                        </td>
                        <td class="small">${this.escapeHtml(r.location || 'India')}</td>
                        <td class="small">
                            <div>${this.escapeHtml(r.reporter_name || 'Citizen')}</div>
                            <div class="text-muted" style="font-size:0.74rem;">${r.is_anonymous == 1 ? 'Anonymous' : this.escapeHtml(r.reporter_email || '')}</div>
                        </td>
                        <td class="small">
                            <div>${App.getStatusBadge(r.status)} ${overdueBadge}</div>
                            <div class="text-muted" style="font-size:0.72rem;">Due: ${this.escapeHtml(r.due_at || 'N/A')}</div>
                        </td>
                        <td>${officerBlock}</td>
                        <td class="text-end text-nowrap">
                            <button type="button" class="btn btn-sm ${r.assigned_officer_id ? 'btn-outline-primary' : 'btn-primary'} py-0 px-2" ${isClosed ? 'disabled title="Completed request cannot be reassigned"' : ''} onclick="dashboard.openAssignModal(${r.id})">
                                <i class="bi bi-person-plus me-1"></i>${btnLabel}
                            </button>
                            <button type="button" class="btn btn-sm btn-outline-secondary py-0 px-2" onclick="dashboard.openDetailModal(${r.id})" title="View Dossier">
                                <i class="bi bi-eye"></i>
                            </button>
                        </td>
                    </tr>
                `;
            }).join('') || '<tr><td colspan="7" class="text-center py-4 text-secondary">No requests match your filters.</td></tr>';
        } catch (err) {
            console.warn('Requests load failed:', err);
        }
    }

    async loadAdminOfficers() {
        const tbody = document.getElementById('wf-officers-tbody');
        if (!tbody) return;
        const search = document.getElementById('wf-officer-search')?.value || '';

        try {
            const res = await fetch(`api/admin_management.php?action=officers&search=${encodeURIComponent(search)}`);
            const data = await res.json();
            if (!data.success) return;

            tbody.innerHTML = (data.data || []).map(o => {
                const loadColor = o.active_workload >= o.max_active_cases ? 'text-danger fw-bold' : 'text-success fw-bold';
                return `
                    <tr>
                        <td class="font-monospace fw-bold small">${this.escapeHtml(o.officer_code)}</td>
                        <td>
                            <div class="fw-semibold small">${this.escapeHtml(o.name)}</div>
                            <div class="text-muted" style="font-size:0.75rem;">${this.escapeHtml(o.email)} ${o.phone ? '&bull; ' + this.escapeHtml(o.phone) : ''}</div>
                        </td>
                        <td class="small">
                            <div>${this.escapeHtml(o.department)}</div>
                            <div class="text-muted" style="font-size:0.75rem;">${this.escapeHtml(o.designation)}</div>
                        </td>
                        <td class="small">${this.escapeHtml(o.service_area)}</td>
                        <td class="text-center small"><span class="${loadColor}">${o.active_workload}</span> / ${o.max_active_cases}</td>
                        <td>
                            <select class="form-select form-select-fg form-select-sm" style="width:145px;" onchange="dashboard.updateOfficerAvailability(${o.officer_id}, this.value)">
                                <option value="available" ${o.availability === 'available' ? 'selected' : ''}>Available</option>
                                <option value="busy" ${o.availability === 'busy' ? 'selected' : ''}>Busy</option>
                                <option value="unavailable" ${o.availability === 'unavailable' ? 'selected' : ''}>Unavailable</option>
                            </select>
                        </td>
                    </tr>
                `;
            }).join('') || '<tr><td colspan="6" class="text-center py-4 text-secondary">No officers found.</td></tr>';
        } catch (err) {
            console.warn('Officers load failed:', err);
        }
    }

    async loadAdminCitizens() {
        const tbody = document.getElementById('wf-citizens-tbody');
        if (!tbody) return;
        const search = document.getElementById('wf-citizen-search')?.value || '';

        try {
            const res = await fetch(`api/admin_management.php?action=citizens&search=${encodeURIComponent(search)}`);
            const data = await res.json();
            if (!data.success) return;

            tbody.innerHTML = (data.data || []).map(c => {
                const isActive = (c.account_status || 'active') === 'active';
                const nextStatus = isActive ? 'suspended' : 'active';
                return `
                    <tr>
                        <td class="fw-semibold small">${this.escapeHtml(c.name)}</td>
                        <td class="small">
                            <div>${this.escapeHtml(c.email)}</div>
                            <div class="text-muted" style="font-size:0.75rem;">${this.escapeHtml(c.phone || 'Not provided')}</div>
                        </td>
                        <td class="small">${this.escapeHtml(c.location || 'India')}</td>
                        <td class="text-center font-monospace small">${c.total_requests} / <span class="text-primary">${c.active_requests}</span> / <span class="text-success">${c.completed_requests}</span></td>
                        <td><span class="badge ${isActive ? 'bg-success-subtle text-success' : 'bg-danger-subtle text-danger'} border text-uppercase">${this.escapeHtml(c.account_status || 'active')}</span></td>
                        <td class="text-end">
                            <button type="button" class="btn btn-sm ${isActive ? 'btn-outline-danger' : 'btn-outline-success'} py-0 px-2" onclick="dashboard.updateCitizenStatus(${c.id}, '${nextStatus}')">
                                ${isActive ? 'Suspend' : 'Activate'}
                            </button>
                        </td>
                    </tr>
                `;
            }).join('') || '<tr><td colspan="6" class="text-center py-4 text-secondary">No registered citizens found.</td></tr>';
        } catch (err) {
            console.warn('Citizens load failed:', err);
        }
    }

    async loadAdminNotifications() {
        const listEl = document.getElementById('wf-notifications-list');
        if (!listEl) return;
        try {
            const res = await fetch('api/notifications.php?limit=20');
            const data = await res.json();
            if (!data.success) return;

            const badge = document.getElementById('wf-notif-badge');
            if (badge) {
                badge.textContent = data.unread_count;
                badge.classList.toggle('d-none', !data.unread_count);
            }

            listEl.innerHTML = (data.data || []).map(n => `
                <div class="p-2 mb-2 rounded border small ${n.is_read == 0 ? 'bg-primary-subtle border-primary-subtle' : 'bg-light'}">
                    <div class="d-flex justify-content-between align-items-center">
                        <span class="fw-bold">${this.escapeHtml(n.title)}</span>
                        <span class="text-muted" style="font-size:0.72rem;">${this.escapeHtml(n.created_at)}</span>
                    </div>
                    <div class="text-secondary mt-1">${this.escapeHtml(n.message)}</div>
                    ${n.is_read == 0 ? `<div class="text-end mt-1"><button type="button" class="btn btn-link btn-sm p-0" onclick="dashboard.markNotificationRead(${n.id})">Mark read</button></div>` : ''}
                </div>
            `).join('') || '<div class="text-secondary small">No notifications yet.</div>';
        } catch (err) {
            console.warn('Notifications load failed:', err);
        }
    }

    async markNotificationRead(id) {
        await fetch('api/notifications.php', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': this.getAdminCsrf() },
            body: JSON.stringify({ action: 'mark_read', notification_id: id })
        });
        await this.loadAdminNotifications();
    }

    async markAllNotificationsRead() {
        await fetch('api/notifications.php', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': this.getAdminCsrf() },
            body: JSON.stringify({ action: 'mark_all_read' })
        });
        await this.loadAdminNotifications();
    }

    async openAssignModal(requestId) {
        try {
            const res = await fetch(`api/admin_management.php?action=request_detail&id=${requestId}`);
            const data = await res.json();
            if (!data.success) {
                alert(data.error || 'Could not load request details.');
                return;
            }
            const r = data.request;
            document.getElementById('assign-request-id').value = r.id;
            document.getElementById('assign-expected-version').value = r.version || 1;
            document.getElementById('assign-ref-badge').textContent = r.reference_id;
            document.getElementById('assign-req-title').textContent = r.title;
            document.getElementById('assign-mode-label').textContent = r.assigned_officer_id ? 'Reassign Request to Different Officer' : 'Assign Request to Eligible Officer';
            document.getElementById('assign-instructions').value = r.assignment_instructions || '';

            document.getElementById('assign-req-summary').innerHTML = `
                <div class="row g-2">
                    <div class="col-md-4"><strong>Citizen:</strong> ${this.escapeHtml(r.reporter_name || 'Citizen')}</div>
                    <div class="col-md-4"><strong>Location:</strong> ${this.escapeHtml(r.location || 'India')}</div>
                    <div class="col-md-4"><strong>Status:</strong> ${this.escapeHtml(r.status)} (v${r.version || 1})</div>
                    <div class="col-md-12 text-secondary mt-1">${this.escapeHtml(r.description || '')}</div>
                </div>
            `;

            const select = document.getElementById('assign-officer-select');
            select.innerHTML = '<option value="">-- Choose an Officer --</option>' + (data.officers || []).map(o => {
                const disabled = (o.availability === 'unavailable' || o.account_status !== 'active') ? 'disabled' : '';
                const selected = (Number(r.assigned_officer_id) === Number(o.officer_id)) ? 'selected' : '';
                return `<option value="${o.officer_id}" ${disabled} ${selected}>
                    ${this.escapeHtml(o.officer_code)} | ${this.escapeHtml(o.name)} (${this.escapeHtml(o.designation)}) - ${this.escapeHtml(o.service_area)} [${this.escapeHtml(o.availability.toUpperCase())} | Active: ${o.active_workload}/${o.max_active_cases}]
                </option>`;
            }).join('');

            const histEl = document.getElementById('assign-history-list');
            histEl.innerHTML = (data.assignment_history || []).map(h => `
                <div class="border-bottom pb-1 mb-1">
                    <strong>${this.escapeHtml(h.officer_name)} (${this.escapeHtml(h.officer_code)})</strong>
                    &bull; <span class="badge bg-light text-dark border">${this.escapeHtml(h.assignment_status)}</span>
                    <div class="text-muted">Assigned by ${this.escapeHtml(h.assigned_by_name || 'Admin')} on ${this.escapeHtml(h.assigned_at)}</div>
                    ${h.instructions ? `<div class="text-secondary fst-italic">"${this.escapeHtml(h.instructions)}"</div>` : ''}
                </div>
            `).join('') || '<div class="text-secondary">No prior officer assignments for this request.</div>';

            bootstrap.Modal.getOrCreateInstance(document.getElementById('modal-assign-officer')).show();
        } catch (err) {
            alert('Error opening assignment dialog.');
        }
    }

    async submitOfficerAssignment() {
        const btn = document.getElementById('btn-submit-assignment');
        const requestId = Number(document.getElementById('assign-request-id').value);
        const officerId = Number(document.getElementById('assign-officer-select').value);
        const expectedVersion = Number(document.getElementById('assign-expected-version').value);
        const instructions = document.getElementById('assign-instructions').value.trim();

        if (!officerId) {
            alert('Please select an eligible officer.');
            return;
        }

        btn.disabled = true;
        try {
            const res = await fetch('api/admin_management.php', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': this.getAdminCsrf() },
                body: JSON.stringify({
                    action: 'assign_officer',
                    request_id: requestId,
                    officer_id: officerId,
                    expected_version: expectedVersion,
                    instructions
                })
            });
            const data = await res.json();
            if (data.success) {
                bootstrap.Modal.getInstance(document.getElementById('modal-assign-officer'))?.hide();
                App.showToast('ASSIGNMENT SAVED', data.message, 'info');
                await Promise.all([this.refreshWorkflowData(), this.reloadTable(), this.loadInitialData()]);
            } else {
                alert(data.error || 'Assignment failed.');
            }
        } catch (err) {
            alert('Failed to save officer assignment.');
        } finally {
            btn.disabled = false;
        }
    }

    async updateOfficerAvailability(officerId, availability) {
        const res = await fetch('api/admin_management.php', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': this.getAdminCsrf() },
            body: JSON.stringify({ action: 'toggle_officer_availability', officer_id: officerId, availability })
        });
        const data = await res.json();
        if (data.success) {
            App.showToast('OFFICER STATUS', `Duty availability set to ${availability}.`, 'info');
            await this.loadAdminOfficers();
        } else {
            alert(data.error || 'Failed to update officer availability.');
        }
    }

    async updateCitizenStatus(citizenId, status) {
        const res = await fetch('api/admin_management.php', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': this.getAdminCsrf() },
            body: JSON.stringify({ action: 'update_citizen_status', citizen_id: citizenId, account_status: status })
        });
        const data = await res.json();
        if (data.success) {
            App.showToast('CITIZEN STATUS', `Account updated to ${status}.`, 'info');
            await Promise.all([this.loadAdminCitizens(), this.loadAdminOverview()]);
        } else {
            alert(data.error || 'Failed to update citizen status.');
        }
    }

    async submitCreateOfficer() {
        const btn = document.getElementById('btn-submit-create-officer');
        btn.disabled = true;
        try {
            const payload = {
                action: 'create_officer',
                name: document.getElementById('new-off-name').value.trim(),
                email: document.getElementById('new-off-email').value.trim(),
                password: document.getElementById('new-off-password').value,
                phone: document.getElementById('new-off-phone').value.trim(),
                designation: document.getElementById('new-off-designation').value.trim(),
                department: document.getElementById('new-off-department').value.trim(),
                service_area: document.getElementById('new-off-area').value.trim(),
                max_active_cases: Number(document.getElementById('new-off-max').value || 8)
            };
            const res = await fetch('api/admin_management.php', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': this.getAdminCsrf() },
                body: JSON.stringify(payload)
            });
            const data = await res.json();
            if (data.success) {
                bootstrap.Modal.getInstance(document.getElementById('modal-create-officer'))?.hide();
                document.getElementById('form-create-officer').reset();
                App.showToast('OFFICER CREATED', data.message, 'info');
                await Promise.all([this.loadAdminOfficers(), this.loadAdminOverview()]);
            } else {
                alert(data.error || 'Could not create officer.');
            }
        } finally {
            btn.disabled = false;
        }
    }

    async loadAdminSettings() {
        const form = document.getElementById('form-admin-settings');
        if (!form) return;
        try {
            const res = await fetch('api/admin_management.php?action=settings');
            const data = await res.json();
            if (!data.success) return;
            const s = data.settings || {};
            const f = data.configured_flags || {};
            document.getElementById('set-smtp-host').value = s.smtp_host || '';
            document.getElementById('set-smtp-port').value = s.smtp_port || '587';
            document.getElementById('set-smtp-user').value = s.smtp_user || '';
            document.getElementById('set-smtp-from').value = s.smtp_from_email || '';
            document.getElementById('set-otp-from').value = s.otp_from_email || '';
            document.getElementById('set-twilio-sid').value = s.twilio_account_sid || '';
            document.getElementById('set-twilio-from').value = s.twilio_from_number || '';
            document.getElementById('set-google-id').value = s.google_client_id || '';

            const setFlag = (id, configured) => {
                const el = document.getElementById(id);
                if (!el) return;
                el.textContent = configured ? 'Configured' : 'Not set';
                el.className = configured ? 'badge bg-success-subtle text-success border ms-1' : 'badge bg-light text-secondary border ms-1';
            };
            setFlag('flag-smtp-pass', f.smtp_pass_set);
            setFlag('flag-resend', f.resend_api_key_set);
            setFlag('flag-twilio', f.twilio_auth_token_set);
            setFlag('flag-fast2sms', f.fast2sms_api_key_set);
            setFlag('flag-google-sec', f.google_client_secret_set);
            setFlag('flag-gemini', f.gemini_api_key_set);
            setFlag('flag-vt', f.virustotal_api_key_set);
            setFlag('flag-gsb', f.safe_browsing_key_set);
        } catch (err) {
            console.warn('Settings load failed:', err);
        }
    }

    async saveAdminSettings() {
        const btn = document.getElementById('btn-save-settings');
        btn.disabled = true;
        try {
            const payload = {
                action: 'save_settings',
                smtp_host: document.getElementById('set-smtp-host').value.trim(),
                smtp_port: document.getElementById('set-smtp-port').value.trim(),
                smtp_user: document.getElementById('set-smtp-user').value.trim(),
                smtp_pass: document.getElementById('set-smtp-pass').value,
                smtp_from_email: document.getElementById('set-smtp-from').value.trim(),
                resend_api_key: document.getElementById('set-resend-key').value,
                otp_from_email: document.getElementById('set-otp-from').value.trim(),
                twilio_account_sid: document.getElementById('set-twilio-sid').value.trim(),
                twilio_auth_token: document.getElementById('set-twilio-token').value,
                twilio_from_number: document.getElementById('set-twilio-from').value.trim(),
                fast2sms_api_key: document.getElementById('set-fast2sms-key').value,
                google_client_id: document.getElementById('set-google-id').value.trim(),
                google_client_secret: document.getElementById('set-google-secret').value,
                gemini_api_key: document.getElementById('set-gemini-key').value,
                virustotal_api_key: document.getElementById('set-vt-key').value,
                safe_browsing_api_key: document.getElementById('set-gsb-key').value
            };
            const res = await fetch('api/admin_management.php', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': this.getAdminCsrf() },
                body: JSON.stringify(payload)
            });
            const data = await res.json();
            if (data.success) {
                App.showToast('SETTINGS SAVED', data.message, 'info');
                ['set-smtp-pass', 'set-resend-key', 'set-twilio-token', 'set-fast2sms-key', 'set-google-secret', 'set-gemini-key', 'set-vt-key', 'set-gsb-key']
                    .forEach((id) => { const el = document.getElementById(id); if (el) el.value = ''; });
                await Promise.all([this.loadAdminSettings(), this.loadAdminOverview()]);
            } else {
                alert(data.error || 'Could not save settings.');
            }
        } finally {
            btn.disabled = false;
        }
    }
}

// Global instance
let dashboard;
document.addEventListener('DOMContentLoaded', () => {
    dashboard = new DashboardController();
});
