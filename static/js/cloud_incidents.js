/* Cloud Incidents Logbook Page Controller (Phase 4 Search, Filters, & Direct Investigation) */
const IncidentsPage = {
    deviceId: '',
    severity: 'ALL',
    verification: 'ALL',
    classification: 'ALL',
    searchQuery: '',
    dateFrom: '',
    dateTo: '',
    datePreset: 'all',
    page: 1,
    pageSize: 20,
    searchTimer: null,

    async init() {
        const root = document.getElementById('incidents-root');
        this.deviceId = root ? (root.dataset.initialDevice || '') : '';

        const searchEl = document.getElementById('inc-search-input');
        searchEl?.addEventListener('input', (e) => {
            clearTimeout(this.searchTimer);
            this.searchTimer = setTimeout(() => {
                this.searchQuery = (e.target.value || '').trim();
                this.page = 1;
                this.load();
            }, 240);
        });

        document.getElementById('inc-device-filter')?.addEventListener('change', (e) => {
            this.deviceId = e.target.value;
            this.page = 1;
            this.load();
        });
        document.getElementById('inc-severity-filter')?.addEventListener('change', (e) => {
            this.severity = e.target.value;
            this.page = 1;
            this.load();
        });
        document.getElementById('inc-ver-filter')?.addEventListener('change', (e) => {
            this.verification = e.target.value;
            this.page = 1;
            this.load();
        });
        document.getElementById('inc-cls-filter')?.addEventListener('change', (e) => {
            this.classification = e.target.value;
            this.page = 1;
            this.load();
        });

        document.getElementById('inc-date-from')?.addEventListener('change', (e) => {
            this.dateFrom = e.target.value || '';
            this.setPresetActive('');
            this.page = 1;
            this.load();
        });
        document.getElementById('inc-date-to')?.addEventListener('change', (e) => {
            this.dateTo = e.target.value || '';
            this.setPresetActive('');
            this.page = 1;
            this.load();
        });

        document.querySelectorAll('#inc-date-presets .range-btn').forEach(btn => {
            btn.addEventListener('click', () => {
                const preset = btn.dataset.preset || 'all';
                this.applyDatePreset(preset);
                this.page = 1;
                this.load();
            });
        });

        document.getElementById('inc-clear-filters')?.addEventListener('click', () => {
            this.resetFilters();
            this.load();
        });

        document.getElementById('inc-prev-btn')?.addEventListener('click', () => {
            if (this.page > 1) {
                this.page -= 1;
                this.load();
            }
        });
        document.getElementById('inc-next-btn')?.addEventListener('click', () => {
            this.page += 1;
            this.load();
        });

        await this.loadDeviceChoices();
        CloudCore.registerRefresh(() => this.load());
        await this.load();
    },

    setPresetActive(preset) {
        this.datePreset = preset;
        document.querySelectorAll('#inc-date-presets .range-btn').forEach(btn => {
            btn.classList.toggle('active', btn.dataset.preset === preset);
        });
    },

    applyDatePreset(preset) {
        this.setPresetActive(preset);
        const fromEl = document.getElementById('inc-date-from');
        const toEl = document.getElementById('inc-date-to');
        if (fromEl) fromEl.value = '';
        if (toEl) toEl.value = '';

        if (preset === 'all') {
            this.dateFrom = '';
            this.dateTo = '';
            return;
        }
        const hours = preset === '24h' ? 24 : (preset === '7d' ? 24 * 7 : 24 * 30);
        const since = new Date(Date.now() - hours * 3600 * 1000);
        this.dateFrom = since.toISOString();
        this.dateTo = '';
    },

    resetFilters() {
        this.deviceId = '';
        this.severity = 'ALL';
        this.verification = 'ALL';
        this.classification = 'ALL';
        this.searchQuery = '';
        this.dateFrom = '';
        this.dateTo = '';
        this.page = 1;
        this.setPresetActive('all');

        const setVal = (id, v) => {
            const el = document.getElementById(id);
            if (el) el.value = v;
        };
        setVal('inc-search-input', '');
        setVal('inc-device-filter', '');
        setVal('inc-severity-filter', 'ALL');
        setVal('inc-ver-filter', 'ALL');
        setVal('inc-cls-filter', 'ALL');
        setVal('inc-date-from', '');
        setVal('inc-date-to', '');
    },

    hasActiveFilters() {
        return Boolean(
            this.deviceId ||
            this.severity !== 'ALL' ||
            this.verification !== 'ALL' ||
            this.classification !== 'ALL' ||
            this.searchQuery ||
            this.dateFrom ||
            this.dateTo
        );
    },

    async loadDeviceChoices() {
        const sel = document.getElementById('inc-device-filter');
        if (!sel) return;
        try {
            const data = await CloudCore.apiFetch('/api/cloud/devices');
            sel.innerHTML = '<option value="">ALL DEVICES</option>' +
                (data.devices || []).map(d => `<option value="${CloudCore.esc(d.id)}">${CloudCore.esc(d.label)}</option>`).join('');
            if (this.deviceId) sel.value = this.deviceId;
        } catch (_) {}
    },

    _toUtcBound(val, endOfDay) {
        if (!val) return '';
        if (val.includes('T')) return val;
        // Convert local YYYY-MM-DD input cleanly to UTC ISO boundary
        const parts = val.split('-').map(Number);
        if (parts.length !== 3 || parts.some(Number.isNaN)) return val;
        const dt = endOfDay
            ? new Date(parts[0], parts[1] - 1, parts[2], 23, 59, 59, 999)
            : new Date(parts[0], parts[1] - 1, parts[2], 0, 0, 0, 0);
        return Number.isNaN(dt.getTime()) ? val : dt.toISOString();
    },

    async load() {
        const errBox = document.getElementById('incidents-error');
        const tbody = document.getElementById('cloud-incidents-tbody');
        if (errBox) errBox.style.display = 'none';
        if (tbody) {
            tbody.innerHTML = '<tr><td colspan="7" class="state-cell">Loading cloud incidents...</td></tr>';
        }

        const params = new URLSearchParams({
            page: String(this.page),
            page_size: String(this.pageSize)
        });
        if (this.deviceId) params.set('device_id', this.deviceId);
        if (this.severity !== 'ALL') params.set('severity', this.severity);
        if (this.verification !== 'ALL') params.set('verification', this.verification);
        if (this.classification !== 'ALL') params.set('classification', this.classification);
        if (this.searchQuery) params.set('q', this.searchQuery);
        if (this.dateFrom) params.set('date_from', this._toUtcBound(this.dateFrom, false));
        if (this.dateTo) params.set('date_to', this._toUtcBound(this.dateTo, true));

        try {
            const data = await CloudCore.apiFetch(`/api/cloud/incidents?${params.toString()}`);
            this.render(data.incidents || [], data.pagination || {});
        } catch (err) {
            if (errBox) {
                errBox.style.display = 'block';
                errBox.innerText = `Unable to load cloud incidents: ${err.message}`;
            }
            if (tbody) {
                tbody.innerHTML = '<tr><td colspan="7" class="state-cell">Cloud incident service unavailable. Check network connectivity and retry.</td></tr>';
            }
        }
    },

    render(incidents, pag) {
        const tbody = document.getElementById('cloud-incidents-tbody');
        const info = document.getElementById('inc-page-info');
        const prevBtn = document.getElementById('inc-prev-btn');
        const nextBtn = document.getElementById('inc-next-btn');

        if (info) info.innerText = `Page ${pag.page || 1} of ${pag.total_pages || 1} (${pag.total_items || 0} incident(s))`;
        if (prevBtn) prevBtn.disabled = !pag.has_prev;
        if (nextBtn) nextBtn.disabled = !pag.has_next;

        if (!tbody) return;
        if (incidents.length === 0) {
            const emptyMsg = this.hasActiveFilters()
                ? 'No real cloud incidents match your current search or filter criteria.'
                : 'No real cloud incidents recorded yet. Simulated local demos are isolated and never uploaded.';
            tbody.innerHTML = `<tr><td colspan="7" class="state-cell">${CloudCore.esc(emptyMsg)}</td></tr>`;
            return;
        }

        tbody.innerHTML = incidents.map(inc => {
            const ver = (inc.verification_status || 'SUSPECTED').toUpperCase();
            const incUrl = `/cloud/incidents/${encodeURIComponent(inc.id)}`;
            const pdfUrl = `/api/cloud/incidents/${encodeURIComponent(inc.id)}/report.pdf`;
            return `
                <tr>
                    <td class="mono">
                        <a class="device-name-link" href="${incUrl}">${CloudCore.esc(inc.local_incident_id)}</a>
                    </td>
                    <td><a class="device-name-link" href="/cloud/devices/${encodeURIComponent(inc.device_id)}">${CloudCore.esc(inc.device_label || 'Device')}</a></td>
                    <td>${CloudCore.esc(CloudCore.formatLocalDateTime(inc.occurred_at))}</td>
                    <td><span class="status-pill ${CloudCore.esc(inc.severity)}">${CloudCore.esc(inc.severity)}</span></td>
                    <td>
                        <span class="verification-tag ${CloudCore.esc(ver)}">${CloudCore.esc(CloudCore.verificationLabel(ver))}</span>
                        <div class="mono-sub">${CloudCore.esc(inc.classification || ver)}</div>
                    </td>
                    <td>
                        <div style="font-weight:600; color:var(--text-primary);">${CloudCore.esc(inc.title)}</div>
                        <div class="mono-sub">${CloudCore.esc(inc.summary)}</div>
                    </td>
                    <td>
                        <div class="filter-bar">
                            <a class="btn-investigate nav-link-btn" style="margin-top:0;" href="${incUrl}">[ INVESTIGATE ]</a>
                            <a class="console-btn nav-link-btn" href="${pdfUrl}" title="Download Forensic PDF Report">PDF</a>
                        </div>
                    </td>
                </tr>
            `;
        }).join('');
    }
};

document.addEventListener('DOMContentLoaded', () => IncidentsPage.init());
