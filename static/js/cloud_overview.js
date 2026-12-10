/* Fleet Overview Page Controller */
const OverviewPage = {
    async load() {
        const errBox = document.getElementById('overview-error');
        if (errBox) errBox.style.display = 'none';

        try {
            const data = await CloudCore.apiFetch('/api/cloud/overview');
            this.renderKpis(data.registration_counts, data.connectivity_counts);
            this.renderFleetMetrics(data.fleet_metrics);
            this.renderIncidentDist(data.incident_summary);
            this.renderDevicesTable(data.devices || []);
            this.renderRecentIncidents(data.recent_incidents || []);
        } catch (err) {
            if (errBox) {
                errBox.style.display = 'block';
                errBox.innerText = `Unable to load fleet overview: ${err.message}`;
            }
        }
    },

    renderKpis(reg, conn) {
        reg = reg || { total: 0, active: 0, revoked: 0 };
        conn = conn || { online: 0, degraded: 0, offline: 0, never_seen: 0, revoked: 0 };
        document.getElementById('kpi-total-devices').innerText = reg.total;
        document.getElementById('kpi-reg-breakdown').innerText = `${reg.active} active · ${reg.revoked} revoked`;
        document.getElementById('kpi-online-devices').innerText = conn.online;
        document.getElementById('kpi-degraded-devices').innerText = conn.degraded;
        document.getElementById('kpi-offline-devices').innerText = conn.offline;
        document.getElementById('kpi-offline-sub').innerText = conn.never_seen > 0
            ? `${conn.offline_stale || 0} stale · ${conn.never_seen} never synced`
            : 'No recent batches (>10m)';
        document.getElementById('kpi-revoked-devices').innerText = conn.revoked;
        const onbBanner = document.getElementById('overview-onboarding-banner');
        if (onbBanner) {
            onbBanner.style.display = reg.total === 0 ? 'flex' : 'none';
        }
    },

    renderFleetMetrics(fm) {
        const pill = document.getElementById('overview-fleet-freshness');
        const body = document.getElementById('overview-fleet-metrics');
        if (!body) return;

        const freshness = (fm && fm.freshness) || 'UNAVAILABLE';
        if (pill) {
            pill.className = `freshness-pill ${freshness}`;
            pill.innerText = CloudCore.freshnessLabel(freshness);
        }

        if (!fm || !fm.available) {
            body.innerHTML = `
                <div class="state-box empty-state">
                    No real cloud telemetry batches available for active devices yet.
                    Start the standalone agent with <code>python -m agent --enable-cloud-sync</code> after pairing a workstation.
                </div>
            `;
            return;
        }

        const barClass = (v, warn, crit) => v >= crit ? 'critical' : (v >= warn ? 'warning' : '');
        body.innerHTML = `
            <div class="fleet-meters-grid">
                <div class="metric-row">
                    <div class="metric-label">
                        <span>FLEET CPU AVG (PEAK ${fm.cpu_max}%)</span>
                        <span class="metric-val">${fm.cpu_avg}%</span>
                    </div>
                    <div class="meter-bar-track">
                        <div class="meter-bar-fill ${barClass(fm.cpu_avg, 80, 95)}" style="width:${Math.min(100, fm.cpu_avg)}%;"></div>
                    </div>
                </div>
                <div class="metric-row">
                    <div class="metric-label">
                        <span>FLEET MEMORY AVG (PEAK ${fm.memory_max}%)</span>
                        <span class="metric-val">${fm.memory_avg}%</span>
                    </div>
                    <div class="meter-bar-track">
                        <div class="meter-bar-fill ${barClass(fm.memory_avg, 85, 92)}" style="width:${Math.min(100, fm.memory_avg)}%;"></div>
                    </div>
                </div>
                <div class="metric-row">
                    <div class="metric-label">
                        <span>FLEET DISK AVG (PEAK ${fm.disk_max}%)</span>
                        <span class="metric-val">${fm.disk_avg}%</span>
                    </div>
                    <div class="meter-bar-track">
                        <div class="meter-bar-fill ${barClass(fm.disk_avg, 88, 96)}" style="width:${Math.min(100, fm.disk_avg)}%;"></div>
                    </div>
                </div>
            </div>
            <div class="fleet-net-strip">
                <div class="fleet-net-cell">
                    <span class="lbl">LATEST WINDOW TX</span>
                    <span class="val">${CloudCore.formatBytes(fm.net_sent_bytes)}</span>
                </div>
                <div class="fleet-net-cell">
                    <span class="lbl">LATEST WINDOW RX</span>
                    <span class="val">${CloudCore.formatBytes(fm.net_recv_bytes)}</span>
                </div>
                <div class="fleet-net-cell">
                    <span class="lbl">REPORTING NODES / SAMPLES</span>
                    <span class="val">${fm.reporting_devices} node(s) · ${fm.total_samples}</span>
                </div>
            </div>
        `;
    },

    renderIncidentDist(summary) {
        const body = document.getElementById('overview-incident-dist');
        if (!body) return;
        const total = (summary && summary.recent_count) || 0;
        const allTotal = (summary && summary.total_count) || 0;
        const sev = (summary && summary.by_severity) || { CRITICAL: 0, WARN: 0, INFO: 0 };
        const ver = (summary && summary.by_verification) || { CONFIRMED: 0, OBSERVED: 0, SUSPECTED: 0 };

        if (allTotal === 0) {
            body.innerHTML = `
                <div class="state-box empty-state">
                    No real cloud incidents recorded across your fleet.
                    Simulated demo incidents are strictly isolated locally and never uploaded.
                </div>
            `;
            return;
        }

        const pct = (n) => total > 0 ? Math.round((n / total) * 100) : 0;
        body.innerHTML = `
            <div class="panel-sub-note" style="margin-bottom:0.85rem;">
                Total stored cloud incidents: <strong style="color:var(--text-primary);">${allTotal}</strong> (distribution across last ${total} incident(s))
            </div>
            <div class="dist-grid">
                <div>
                    <div class="dist-col-title">// BY SEVERITY</div>
                    <div class="dist-row">
                        <div class="metric-label"><span>CRITICAL</span><span class="metric-val" style="color:var(--accent-red);">${sev.CRITICAL}</span></div>
                        <div class="meter-bar-track"><div class="meter-bar-fill critical" style="width:${pct(sev.CRITICAL)}%;"></div></div>
                    </div>
                    <div class="dist-row">
                        <div class="metric-label"><span>WARN</span><span class="metric-val" style="color:var(--accent-amber);">${sev.WARN}</span></div>
                        <div class="meter-bar-track"><div class="meter-bar-fill warning" style="width:${pct(sev.WARN)}%;"></div></div>
                    </div>
                    <div class="dist-row">
                        <div class="metric-label"><span>INFO</span><span class="metric-val">${sev.INFO}</span></div>
                        <div class="meter-bar-track"><div class="meter-bar-fill" style="width:${pct(sev.INFO)}%;"></div></div>
                    </div>
                </div>
                <div>
                    <div class="dist-col-title">// BY CLASSIFICATION</div>
                    <div class="dist-row">
                        <div class="metric-label"><span>CONFIRMED FAILURE</span><span class="metric-val" style="color:var(--accent-red);">${ver.CONFIRMED}</span></div>
                        <div class="meter-bar-track"><div class="meter-bar-fill critical" style="width:${pct(ver.CONFIRMED)}%;"></div></div>
                    </div>
                    <div class="dist-row">
                        <div class="metric-label"><span>OBSERVED EXIT</span><span class="metric-val">${ver.OBSERVED}</span></div>
                        <div class="meter-bar-track"><div class="meter-bar-fill" style="width:${pct(ver.OBSERVED)}%;"></div></div>
                    </div>
                    <div class="dist-row">
                        <div class="metric-label"><span>SUSPECTED ANOMALY</span><span class="metric-val" style="color:var(--accent-amber);">${ver.SUSPECTED}</span></div>
                        <div class="meter-bar-track"><div class="meter-bar-fill warning" style="width:${pct(ver.SUSPECTED)}%;"></div></div>
                    </div>
                </div>
            </div>
        `;
    },

    renderDevicesTable(devices) {
        const tbody = document.getElementById('overview-devices-tbody');
        if (!tbody) return;
        if (devices.length === 0) {
            tbody.innerHTML = '<tr><td colspan="5" class="state-cell">No devices registered yet. Open <a href="/cloud/devices" class="device-name-link">Devices</a> to pair a workstation.</td></tr>';
            return;
        }

        tbody.innerHTML = devices.slice(0, 8).map(d => {
            const lt = d.latest_telemetry;
            const metricsCell = lt
                ? `${lt.cpu_avg}% / ${lt.memory_avg}% <span class="mono-sub">(${lt.sample_count}s)</span>`
                : '<span class="mono-sub">Unavailable</span>';
            const lastSeen = d.effective_last_seen_at
                ? `${CloudCore.formatLocalDateTime(d.effective_last_seen_at)}<div class="mono-sub">${CloudCore.formatAge(d.last_seen_age_seconds)}</div>`
                : '<span class="mono-sub">Never synced</span>';
            return `
                <tr>
                    <td>
                        <a class="device-name-link" href="/cloud/devices/${encodeURIComponent(d.id)}">${CloudCore.esc(d.label)}</a>
                        <div class="mono-sub">${CloudCore.esc(d.os_family)} · ${CloudCore.esc(d.agent_device_id)}</div>
                    </td>
                    <td><span class="status-pill ${CloudCore.esc(d.registration_status)}">${CloudCore.esc(d.registration_status)}</span></td>
                    <td><span class="status-pill ${CloudCore.esc(d.connectivity_status)}">${CloudCore.esc(CloudCore.connectivityLabel(d.connectivity_status))}</span></td>
                    <td>${metricsCell}</td>
                    <td>${lastSeen}</td>
                </tr>
            `;
        }).join('');
    },

    renderRecentIncidents(incidents) {
        const el = document.getElementById('overview-recent-incidents');
        if (!el) return;
        if (incidents.length === 0) {
            el.innerHTML = '<div class="state-box empty-state">No recent cloud incidents recorded.</div>';
            return;
        }
        el.innerHTML = incidents.slice(0, 5).map(inc => {
            const ver = (inc.verification_status || 'SUSPECTED').toUpperCase();
            const cardCls = ver === 'OBSERVED' ? 'observed-card' : (ver === 'SUSPECTED' ? 'suspected-card' : '');
            return `
                <div class="incident-card-sm ${cardCls}" style="margin-bottom:0.7rem;">
                    <div class="inc-card-head">
                        <span class="inc-card-id">${CloudCore.esc(inc.local_incident_id)}</span>
                        <span class="inc-card-time">${CloudCore.esc(CloudCore.formatLocalDateTime(inc.occurred_at))}</span>
                    </div>
                    <div class="inc-meta-pills">
                        <span class="status-pill ${CloudCore.esc(inc.severity)}">${CloudCore.esc(inc.severity)}</span>
                        <span class="verification-tag ${CloudCore.esc(ver)}">${CloudCore.esc(CloudCore.verificationLabel(ver))}</span>
                        <span class="origin-pill">${CloudCore.esc(inc.device_label || 'Device')}</span>
                    </div>
                    <div class="inc-card-title">${CloudCore.esc(inc.title)}</div>
                    <a class="btn-investigate nav-link-btn" href="/cloud/incidents/${encodeURIComponent(inc.id)}">
                        [ INVESTIGATE INCIDENT → ]
                    </a>
                </div>
            `;
        }).join('');
    }
};

document.addEventListener('DOMContentLoaded', () => {
    CloudCore.registerRefresh(() => OverviewPage.load());
    OverviewPage.load();
});
