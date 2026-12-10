/* Individual Device Detail Page Controller */
const DeviceDetailPage = {
    deviceId: '',
    currentRange: '1h',
    device: null,

    init() {
        const card = document.getElementById('device-header-card');
        this.deviceId = card ? card.dataset.deviceId : '';

        document.querySelectorAll('#detail-range-buttons .range-btn').forEach(btn => {
            btn.addEventListener('click', () => {
                document.querySelectorAll('#detail-range-buttons .range-btn').forEach(b => b.classList.remove('active'));
                btn.classList.add('active');
                this.currentRange = btn.dataset.range || '1h';
                this.loadTelemetry();
            });
        });

        CloudCore.registerRefresh(() => this.loadAll());
        this.loadAll();
    },

    async loadAll() {
        await Promise.all([this.loadDevice(), this.loadTelemetry()]);
    },

    showActionBanner(html, type = 'info') {
        const el = document.getElementById('detail-action-banner');
        if (!el) return;
        el.style.display = 'block';
        el.innerHTML = `<div class="forensic-alert ${type}">${html}</div>`;
    },

    async loadDevice() {
        const errBox = document.getElementById('detail-error');
        if (errBox) errBox.style.display = 'none';

        try {
            const data = await CloudCore.apiFetch(`/api/cloud/devices/${encodeURIComponent(this.deviceId)}`);
            this.device = data.device;
            this.renderDeviceHeader(data.device);
            this.renderCredentials(data.credentials || []);
            this.renderIncidents(data.recent_incidents || []);
        } catch (err) {
            if (errBox) {
                errBox.style.display = 'block';
                errBox.innerText = `Unable to load device detail: ${err.message}`;
            }
        }
    },

    renderDeviceHeader(d) {
        const badges = document.getElementById('detail-status-badges');
        if (badges) {
            badges.innerHTML = `
                <span class="status-pill ${CloudCore.esc(d.registration_status)}">REG: ${CloudCore.esc(d.registration_status)}</span>
                <span class="status-pill ${CloudCore.esc(d.connectivity_status)}">CONN: ${CloudCore.esc(CloudCore.connectivityLabel(d.connectivity_status))}</span>
                <span class="freshness-pill ${CloudCore.esc(d.telemetry_freshness)}">${CloudCore.esc(CloudCore.freshnessLabel(d.telemetry_freshness))}</span>
            `;
        }

        const isActive = d.registration_status === 'ACTIVE';
        const body = document.getElementById('detail-summary-body');
        if (!body) return;

        body.innerHTML = `
            <div class="detail-grid">
                <div class="kv-list">
                    <div class="kv-row"><span class="kv-k">DEVICE LABEL:</span><span class="kv-v"><strong>${CloudCore.esc(d.label)}</strong></span></div>
                    <div class="kv-row"><span class="kv-k">AGENT DEVICE ID:</span><span class="kv-v mono">${CloudCore.esc(d.agent_device_id)}</span></div>
                    <div class="kv-row"><span class="kv-k">CLOUD UUID:</span><span class="kv-v mono">${CloudCore.esc(d.id)}</span></div>
                    <div class="kv-row"><span class="kv-k">PLATFORM:</span><span class="kv-v">${CloudCore.esc(d.os_family)} ${CloudCore.esc(d.os_release)} (${CloudCore.esc(d.architecture)}, ${CloudCore.esc(d.cpu_count)} logical CPUs)</span></div>
                    <div class="kv-row"><span class="kv-k">HOSTNAME HASH:</span><span class="kv-v mono">${CloudCore.esc(d.hostname_hash || '--')}</span></div>
                    <div class="kv-row"><span class="kv-k">LAST SEEN (LOCAL):</span><span class="kv-v">${CloudCore.esc(CloudCore.formatLocalDateTime(d.effective_last_seen_at))} (${CloudCore.esc(CloudCore.formatAge(d.last_seen_age_seconds))})</span></div>
                    <div class="kv-row"><span class="kv-k">REGISTERED (LOCAL):</span><span class="kv-v">${CloudCore.esc(CloudCore.formatLocalDateTime(d.created_at))}</span></div>
                    ${d.revoked_at ? `<div class="kv-row"><span class="kv-k">REVOKED AT (LOCAL):</span><span class="kv-v" style="color:var(--accent-red);">${CloudCore.esc(CloudCore.formatLocalDateTime(d.revoked_at))}</span></div>` : ''}
                </div>

                <div class="detail-actions-panel">
                    ${isActive ? `
                        <div>
                            <div class="forensic-label" style="margin-bottom:0.4rem;">SECURE DEVICE RENAME</div>
                            <form id="form-rename-device" class="forensic-inline-form">
                                <input class="forensic-input" id="rename-label-input" type="text" maxlength="120" required value="${CloudCore.esc(d.label)}">
                                <button type="submit" class="console-btn">[ RENAME ]</button>
                            </form>
                        </div>
                        <div style="border-top:1px solid var(--border-color); padding-top:0.85rem;">
                            <div class="forensic-label" style="margin-bottom:0.5rem;">CREDENTIAL LIFECYCLE (SERVER-SIDE ONLY)</div>
                            <div class="recon-empty-actions">
                                <button type="button" class="console-btn" id="btn-detail-rotate">🔄 ROTATE CREDENTIALS</button>
                                <button type="button" class="btn-investigate" style="margin-top:0; padding:0.42rem 0.8rem;" id="btn-detail-revoke">⛔ REVOKE DEVICE</button>
                            </div>
                        </div>
                    ` : `
                        <div class="forensic-alert warn">
                            <strong>PERMANENTLY REVOKED DEVICE:</strong> This device is locked at the database trigger and RLS layers. It cannot be renamed, rotated, or reactivated. Generate a fresh device identity to enroll a rebuilt workstation.
                        </div>
                    `}
                </div>
            </div>
        `;

        if (isActive) {
            document.getElementById('form-rename-device')?.addEventListener('submit', (e) => {
                e.preventDefault();
                this.renameDevice();
            });
            document.getElementById('btn-detail-rotate')?.addEventListener('click', () => this.rotateDevice());
            document.getElementById('btn-detail-revoke')?.addEventListener('click', () => this.revokeDevice());
        }
    },

    async renameDevice() {
        const label = (document.getElementById('rename-label-input')?.value || '').trim();
        if (!label) return;
        try {
            await CloudCore.apiFetch(`/api/cloud/devices/${encodeURIComponent(this.deviceId)}/rename`, {
                method: 'PATCH',
                body: { label }
            });
            this.showActionBanner(`Device renamed to <strong>${CloudCore.esc(label)}</strong>.`, 'info');
            await this.loadDevice();
        } catch (err) {
            this.showActionBanner(CloudCore.esc(err.message), 'error');
        }
    },

    async rotateDevice() {
        try {
            const data = await CloudCore.apiFetch(`/api/cloud/devices/${encodeURIComponent(this.deviceId)}/rotate`, {
                method: 'POST',
                body: { mode: 'pairing_code' }
            });
            const cmd = `python -m agent pair --code ${data.pairing_code}`;
            this.showActionBanner(
                `<strong>PRIOR CREDENTIALS ROTATED.</strong> Single-use re-pairing code: <code style="color:var(--accent-amber); font-size:1.05rem;">${CloudCore.esc(data.pairing_code)}</code><br>Run on workstation: <code>${CloudCore.esc(cmd)}</code>`,
                'info'
            );
            await this.loadDevice();
        } catch (err) {
            this.showActionBanner(CloudCore.esc(err.message), 'error');
        }
    },

    async revokeDevice() {
        if (!window.confirm('Permanently revoke this device and all active credentials? Revoked devices cannot be reactivated.')) {
            return;
        }
        try {
            await CloudCore.apiFetch(`/api/cloud/devices/${encodeURIComponent(this.deviceId)}/revoke`, {
                method: 'POST',
                body: { reason: 'Revoked from Device Detail Console' }
            });
            this.showActionBanner('Device and all active credentials permanently revoked.', 'warn');
            await this.loadDevice();
        } catch (err) {
            this.showActionBanner(CloudCore.esc(err.message), 'error');
        }
    },

    async loadTelemetry() {
        try {
            const data = await CloudCore.apiFetch(
                `/api/cloud/telemetry?device_id=${encodeURIComponent(this.deviceId)}&range=${encodeURIComponent(this.currentRange)}&page=1&page_size=60`
            );
            const series = data.chart_series || [];
            const freshness = (data.freshness && data.freshness.status) || 'UNAVAILABLE';
            const pill = document.getElementById('detail-telemetry-freshness');
            if (pill) {
                pill.className = `freshness-pill ${freshness}`;
                pill.innerText = CloudCore.freshnessLabel(freshness);
            }

            const tr = data.time_range || {};
            const gapSec = Math.max(240, (tr.bucket_seconds || 60) * 4);
            const spanSec = this.currentRange === '1h' ? 3600 : (this.currentRange === '24h' ? 86400 : 7 * 86400);

            CloudCharts.renderSeries('detail-chart-cpu', series, {
                primaryKey: 'cpu_avg', secondaryKey: 'cpu_max', primaryLabel: 'AVG', secondaryLabel: 'PEAK',
                primaryColor: '#00d2ff', secondaryColor: '#f59e0b', unit: '%', fixedMax: 100, gapSeconds: gapSec, spanSeconds: spanSec
            });
            CloudCharts.renderSeries('detail-chart-mem', series, {
                primaryKey: 'memory_avg', secondaryKey: 'memory_max', primaryLabel: 'AVG', secondaryLabel: 'PEAK',
                primaryColor: '#10b981', secondaryColor: '#f59e0b', unit: '%', fixedMax: 100, gapSeconds: gapSec, spanSeconds: spanSec
            });
            CloudCharts.renderSeries('detail-chart-disk', series, {
                primaryKey: 'disk_avg', secondaryKey: 'disk_max', primaryLabel: 'AVG', secondaryLabel: 'PEAK',
                primaryColor: '#38bdf8', secondaryColor: '#f59e0b', unit: '%', fixedMax: 100, gapSeconds: gapSec, spanSeconds: spanSec
            });
            CloudCharts.renderSeries('detail-chart-net', series, {
                primaryKey: 'net_recv_kbps', secondaryKey: 'net_sent_kbps', primaryLabel: 'RX', secondaryLabel: 'TX',
                primaryColor: '#00d2ff', secondaryColor: '#f59e0b', unit: ' KB/s', fixedMax: null, gapSeconds: gapSec, spanSeconds: spanSec
            });

            const last = series.length ? series[series.length - 1] : null;
            document.getElementById('detail-stat-cpu').innerText = last ? `${last.cpu_avg}% / ${last.cpu_max}%` : 'NO DATA';
            document.getElementById('detail-stat-mem').innerText = last ? `${last.memory_avg}% / ${last.memory_max}%` : 'NO DATA';
            document.getElementById('detail-stat-disk').innerText = last ? `${last.disk_avg}% / ${last.disk_max}%` : 'NO DATA';
            document.getElementById('detail-stat-net').innerText = last ? `↑${last.net_sent_kbps} / ↓${last.net_recv_kbps} KB/s` : 'NO DATA';
        } catch (err) {
            const pill = document.getElementById('detail-telemetry-freshness');
            if (pill) {
                pill.className = 'freshness-pill UNAVAILABLE';
                pill.innerText = 'LOAD ERROR';
            }
        }
    },

    renderCredentials(creds) {
        const tbody = document.getElementById('detail-credentials-tbody');
        if (!tbody) return;
        if (creds.length === 0) {
            tbody.innerHTML = '<tr><td colspan="4" class="state-cell">No credentials recorded for this device.</td></tr>';
            return;
        }
        tbody.innerHTML = creds.map(c => `
            <tr>
                <td class="mono">${CloudCore.esc(c.key_prefix)}…</td>
                <td><span class="status-pill ${CloudCore.esc(c.status)}">${CloudCore.esc(c.status)}</span></td>
                <td>${CloudCore.esc(CloudCore.formatLocalDateTime(c.last_used_at))}</td>
                <td>${CloudCore.esc(CloudCore.formatLocalDateTime(c.created_at))}</td>
            </tr>
        `).join('');
    },

    renderIncidents(incidents) {
        const el = document.getElementById('detail-incidents-list');
        if (!el) return;
        if (incidents.length === 0) {
            el.innerHTML = '<div class="state-box empty-state">No real cloud incidents recorded for this device.</div>';
            return;
        }
        el.innerHTML = incidents.map(inc => `
            <div class="incident-card-sm" style="margin-bottom:0.65rem;">
                <div class="inc-card-head">
                    <span class="inc-card-id">${CloudCore.esc(inc.local_incident_id)}</span>
                    <span class="inc-card-time">${CloudCore.esc(CloudCore.formatLocalDateTime(inc.occurred_at))}</span>
                </div>
                <div class="inc-meta-pills">
                    <span class="status-pill ${CloudCore.esc(inc.severity)}">${CloudCore.esc(inc.severity)}</span>
                    <span class="verification-tag ${CloudCore.esc(inc.verification_status)}">${CloudCore.esc(CloudCore.verificationLabel(inc.verification_status))}</span>
                </div>
                <div class="inc-card-title">${CloudCore.esc(inc.title)}</div>
                <a class="btn-investigate nav-link-btn" href="/cloud/incidents/${encodeURIComponent(inc.id)}">
                    [ INVESTIGATE INCIDENT → ]
                </a>
            </div>
        `).join('');
    }
};

document.addEventListener('DOMContentLoaded', () => DeviceDetailPage.init());
