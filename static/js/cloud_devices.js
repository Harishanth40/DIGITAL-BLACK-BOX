/* Devices Fleet Management Page Controller */
const DevicesPage = {
    searchTimer: null,

    init() {
        const toggleBtn = document.getElementById('btn-toggle-pair-form');
        const panel = document.getElementById('pair-form-panel');
        if (toggleBtn && panel) {
            toggleBtn.addEventListener('click', () => {
                panel.style.display = panel.style.display === 'none' ? 'block' : 'none';
            });
        }

        const pairForm = document.getElementById('form-new-device-pair');
        if (pairForm) {
            pairForm.addEventListener('submit', (e) => {
                e.preventDefault();
                this.generatePairingCode();
            });
        }

        const searchEl = document.getElementById('devices-search');
        if (searchEl) {
            searchEl.addEventListener('input', () => {
                clearTimeout(this.searchTimer);
                this.searchTimer = setTimeout(() => this.load(), 220);
            });
        }

        ['devices-filter-reg', 'devices-filter-conn'].forEach(id => {
            const el = document.getElementById(id);
            if (el) el.addEventListener('change', () => this.load());
        });

        CloudCore.registerRefresh(() => this.load());
        this.load();
    },

    async load() {
        const errBox = document.getElementById('devices-error');
        const tbody = document.getElementById('devices-table-body');
        if (errBox) errBox.style.display = 'none';

        const q = encodeURIComponent((document.getElementById('devices-search')?.value || '').trim());
        const reg = encodeURIComponent(document.getElementById('devices-filter-reg')?.value || 'ALL');
        const conn = encodeURIComponent(document.getElementById('devices-filter-conn')?.value || 'ALL');

        try {
            const data = await CloudCore.apiFetch(`/api/cloud/devices?q=${q}&registration=${reg}&connectivity=${conn}`);
            this.renderRows(data.devices || []);
        } catch (err) {
            if (errBox) {
                errBox.style.display = 'block';
                errBox.innerText = `Unable to load devices: ${err.message}`;
            }
            if (tbody) tbody.innerHTML = '<tr><td colspan="7" class="state-cell">Failed to fetch devices.</td></tr>';
        }
    },

    renderRows(devices) {
        const tbody = document.getElementById('devices-table-body');
        if (!tbody) return;
        if (devices.length === 0) {
            tbody.innerHTML = '<tr><td colspan="7" class="state-cell">No devices match your current filter. Click "+ REGISTER NEW DEVICE" above to enroll a workstation.</td></tr>';
            return;
        }

        tbody.innerHTML = devices.map(d => {
            const lt = d.latest_telemetry;
            const telemetryHtml = lt
                ? `CPU ${lt.cpu_avg}% · RAM ${lt.memory_avg}% · Disk ${lt.disk_avg}%<div class="mono-sub">${CloudCore.freshnessLabel(d.telemetry_freshness)} (${lt.sample_count} samples)</div>`
                : '<span class="mono-sub">No telemetry uploaded</span>';
            const lastSeenHtml = d.effective_last_seen_at
                ? `${CloudCore.formatLocalDateTime(d.effective_last_seen_at)}<div class="mono-sub">${CloudCore.formatAge(d.last_seen_age_seconds)}</div>`
                : '<span class="mono-sub">Never synced</span>';
            const detailUrl = `/cloud/devices/${encodeURIComponent(d.id)}`;
            return `
                <tr>
                    <td>
                        <a class="device-name-link" href="${detailUrl}">${CloudCore.esc(d.label)}</a>
                        <div class="mono-sub">${CloudCore.esc(d.agent_device_id)}</div>
                    </td>
                    <td>
                        ${CloudCore.esc(d.os_family)} ${CloudCore.esc(d.os_release)}
                        <div class="mono-sub">${CloudCore.esc(d.architecture)} · ${CloudCore.esc(d.cpu_count)} vCPU</div>
                    </td>
                    <td><span class="status-pill ${CloudCore.esc(d.registration_status)}">${CloudCore.esc(d.registration_status)}</span></td>
                    <td><span class="status-pill ${CloudCore.esc(d.connectivity_status)}">${CloudCore.esc(CloudCore.connectivityLabel(d.connectivity_status))}</span></td>
                    <td>${telemetryHtml}</td>
                    <td>${lastSeenHtml}</td>
                    <td>
                        <a class="console-btn nav-link-btn" href="${detailUrl}">INSPECT →</a>
                    </td>
                </tr>
            `;
        }).join('');
    },

    async generatePairingCode() {
        const label = (document.getElementById('new-pair-label')?.value || 'Workstation').trim();
        const ttl = parseInt(document.getElementById('new-pair-ttl')?.value || '10', 10);
        const out = document.getElementById('devices-pair-output');
        if (!out) return;
        out.style.display = 'block';
        out.innerHTML = '<div class="state-box loading-state">Generating short-lived single-use pairing code...</div>';

        try {
            const data = await CloudCore.apiFetch('/api/cloud/pairing-codes', {
                method: 'POST',
                body: { label, ttl_minutes: ttl }
            });
            const cmd = `python -m agent pair --code ${data.pairing_code} --label "${label}"`;
            out.innerHTML = `
                <div class="forensic-alert info">
                    <strong>SINGLE-USE PAIRING CODE (expires ${CloudCore.esc(CloudCore.formatLocalDateTime(data.expires_at))}):</strong><br>
                    <code style="font-size:1.15rem; color:var(--accent-amber);">${CloudCore.esc(data.pairing_code)}</code><br><br>
                    Run on the workstation (Windows PowerShell):<br>
                    <code>${CloudCore.esc(cmd)}</code>
                </div>
            `;
        } catch (err) {
            out.innerHTML = `<div class="forensic-alert error">${CloudCore.esc(err.message)}</div>`;
        }
    }
};

document.addEventListener('DOMContentLoaded', () => DevicesPage.init());
