/* Settings, Storage Usage & Retention Page Controller */
const SettingsPage = {
    init() {
        document.getElementById('form-settings-retention')?.addEventListener('submit', (e) => {
            e.preventDefault();
            this.saveRetention();
        });
        CloudCore.registerRefresh(() => this.load());
        this.load();
    },

    async load() {
        const errBox = document.getElementById('settings-error');
        if (errBox) errBox.style.display = 'none';

        try {
            const data = await CloudCore.apiFetch('/api/cloud/storage');
            this.renderStorage(data);
        } catch (err) {
            if (errBox) {
                errBox.style.display = 'block';
                errBox.innerText = `Unable to load storage metrics: ${err.message}`;
            }
        }
    },

    renderStorage(data) {
        const body = document.getElementById('storage-overview-body');
        if (!body) return;

        const rc = data.row_counts || {};
        const pct = Math.min(100, Number(data.free_tier_usage_percent || 0));

        const telInput = document.getElementById('set-telemetry-days');
        const incInput = document.getElementById('set-incident-days');
        if (telInput && data.retention_days) telInput.value = data.retention_days;
        if (incInput && data.incident_retention_days) incInput.value = data.incident_retention_days;

        const syncEl = document.getElementById('set-sync-enabled-val');
        if (syncEl) {
            syncEl.innerText = data.local_cloud_sync_enabled ? 'ENABLED (BLACKBOX_CLOUD_SYNC_ENABLED=1)' : 'DISABLED (LOCAL-ONLY DEFAULT)';
            syncEl.style.color = data.local_cloud_sync_enabled ? 'var(--accent-green)' : 'var(--accent-amber)';
        }

        body.innerHTML = `
            <div class="metric-row" style="margin-bottom:1rem;">
                <div class="metric-label">
                    <span>ESTIMATED FOOTPRINT VS SUPABASE FREE (500 MB)</span>
                    <span class="metric-val">${data.estimated_mb} MB (${pct}%)</span>
                </div>
                <div class="meter-bar-track">
                    <div class="meter-bar-fill ${pct > 80 ? 'critical' : (pct > 50 ? 'warning' : '')}" style="width:${Math.max(1, pct)}%;"></div>
                </div>
            </div>
            <div class="kv-list">
                <div class="kv-row"><span class="kv-k">REGISTERED DEVICES:</span><span class="kv-v">${rc.devices || 0}</span></div>
                <div class="kv-row"><span class="kv-k">TELEMETRY BATCHES (~1 MIN):</span><span class="kv-v">${(rc.telemetry_batches || 0).toLocaleString()}</span></div>
                <div class="kv-row"><span class="kv-k">REAL CLOUD INCIDENTS:</span><span class="kv-v">${(rc.incidents || 0).toLocaleString()}</span></div>
                <div class="kv-row"><span class="kv-k">5-MINUTE INCIDENT SNAPSHOTS:</span><span class="kv-v">${(rc.incident_snapshots || 0).toLocaleString()}</span></div>
                <div class="kv-row"><span class="kv-k">PER-DEVICE INCIDENT CAP:</span><span class="kv-v">${data.max_incidents_per_device || 250} newest / device</span></div>
                <div class="kv-row"><span class="kv-k">ACTIVE TELEMETRY RETENTION:</span><span class="kv-v">${data.retention_days || 14} days</span></div>
                <div class="kv-row"><span class="kv-k">ACTIVE INCIDENT RETENTION:</span><span class="kv-v">${data.incident_retention_days || 90} days</span></div>
            </div>
        `;
    },

    async saveRetention() {
        const resBox = document.getElementById('settings-retention-result');
        const telDays = parseInt(document.getElementById('set-telemetry-days')?.value || '14', 10);
        const incDays = parseInt(document.getElementById('set-incident-days')?.value || '90', 10);

        if (resBox) {
            resBox.style.display = 'block';
            resBox.innerHTML = '<div class="state-box loading-state">Saving retention policy and purging expired cloud records...</div>';
        }
        try {
            const data = await CloudCore.apiFetch('/api/cloud/retention', {
                method: 'POST',
                body: { retention_days: telDays, incident_retention_days: incDays }
            });
            if (resBox) {
                resBox.innerHTML = `
                    <div class="forensic-alert info">
                        Policy saved (Telemetry: <strong>${data.retention_days}d</strong>, Incidents: <strong>${data.incident_retention_days || incDays}d</strong>).
                        Purged <strong>${data.purged_telemetry_batches || 0}</strong> telemetry batches and <strong>${data.purged_incidents || 0}</strong> expired incidents.
                    </div>
                `;
            }
            await this.load();
        } catch (err) {
            if (resBox) {
                resBox.innerHTML = `<div class="forensic-alert error">${CloudCore.esc(err.message)}</div>`;
            }
        }
    }
};

document.addEventListener('DOMContentLoaded', () => SettingsPage.init());
