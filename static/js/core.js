/* ==========================================================================
   DIGITAL BLACK BOX - CORE VISUALIZER ENGINE
   ========================================================================== */

const CoreVisualizer = {
    init() {
        this.counterEl = document.getElementById('core-event-counter');
        this.recDurationEl = document.getElementById('core-rec-duration');
        this.cpuValEl = document.getElementById('core-cpu-val');
        this.cpuBarEl = document.getElementById('core-cpu-bar');
        this.memValEl = document.getElementById('core-mem-val');
        this.memBarEl = document.getElementById('core-mem-bar');
        this.diskValEl = document.getElementById('core-disk-val');
        this.diskBarEl = document.getElementById('core-disk-bar');
        this.netSentEl = document.getElementById('core-net-sent');
        this.netRecvEl = document.getElementById('core-net-recv');
        this.ringProgress = document.getElementById('core-ring-progress');
        this.uptimeEl = document.getElementById('core-uptime-val');
        this.incidentsCountEl = document.getElementById('core-incidents-count-val');
        this.lastIncidentTimeEl = document.getElementById('core-last-incident-time');
        this.recentIncidentsList = document.getElementById('core-recent-incidents-list');
        this.navIncidentCount = document.getElementById('nav-incident-count');

        // Phase 1 standalone agent & diagnostics elements
        this.navSysStatus = document.getElementById('nav-sys-status');
        this.coreRecordingBadge = document.getElementById('core-recording-badge');
        this.coreAgentState = document.getElementById('core-agent-state');
        this.diagDeviceId = document.getElementById('diag-device-id');
        this.diagSamplingRate = document.getElementById('diag-sampling-rate');
        this.pulseSamplingRate = document.getElementById('pulse-sampling-rate');

        this.sysAgentStatus = document.getElementById('sys-agent-status');
        this.sysDeviceId = document.getElementById('sys-device-id');
        this.sysSamplingRate = document.getElementById('sys-sampling-rate');
        this.sysBufferInfo = document.getElementById('sys-buffer-info');
        this.sysWatchedProcs = document.getElementById('sys-watched-procs');
        this.sysSyncPending = document.getElementById('sys-sync-pending');
    },

    escapeHtml(str) {
        return String(str == null ? '' : str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    },

    formatVerificationLabel(verification) {
        switch ((verification || '').toUpperCase()) {
            case 'CONFIRMED':
                return 'CONFIRMED FAILURE';
            case 'OBSERVED':
                return 'OBSERVED EXIT';
            case 'SUSPECTED':
                return 'SUSPECTED ANOMALY';
            case 'SIMULATED':
                return 'SIMULATED';
            default:
                return this.escapeHtml(verification || 'SUSPECTED');
        }
    },

    renderIncidentBadges(inc) {
        const isSim = Boolean(inc.is_simulated) || (inc.verification_status === 'SIMULATED');
        if (isSim) {
            return '<span class="verification-tag SIMULATED">SIMULATED</span>';
        }
        const verification = (inc.verification_status || 'SUSPECTED').toUpperCase();
        const label = this.formatVerificationLabel(verification);
        return `
            <span class="origin-pill REAL">REAL</span>
            <span class="verification-tag ${this.escapeHtml(verification)}">${label}</span>
        `;
    },

    update(statusData) {
        if (!statusData) return;

        // Event counter & recording duration
        if (this.counterEl) this.counterEl.innerText = (statusData.total_events || 0).toLocaleString();
        if (this.recDurationEl) this.recDurationEl.innerText = statusData.recording_duration || '00:00:00';
        if (this.uptimeEl) this.uptimeEl.innerText = `${statusData.uptime_seconds || 0}s`;
        if (this.incidentsCountEl) this.incidentsCountEl.innerText = statusData.total_incidents || 0;
        if (this.navIncidentCount) this.navIncidentCount.innerText = statusData.total_incidents || 0;

        // Standalone agent health indicators based on live heartbeat + recent telemetry
        const recordingActive = Boolean(statusData.recording_active);
        const isDegraded = statusData.status === 'DEGRADED';
        const agentStatusText = statusData.agent_status || (recordingActive ? 'ONLINE // RECORDING' : 'AGENT OFFLINE // STANDBY');

        if (this.navSysStatus) {
            this.navSysStatus.innerText = agentStatusText;
            this.navSysStatus.className = 'val online-val' + (recordingActive ? '' : ' offline');
        }
        if (this.coreAgentState) {
            this.coreAgentState.innerText = recordingActive ? 'CONNECTED' : (isDegraded ? 'STALLED' : 'STANDBY');
            this.coreAgentState.className = 'net-val ' + (recordingActive ? 'success' : 'offline');
        }
        if (this.coreRecordingBadge) {
            if (recordingActive) {
                this.coreRecordingBadge.innerHTML = '<span class="red-dot pulse">●</span> RECORDING';
            } else if (isDegraded) {
                this.coreRecordingBadge.innerHTML = '<span style="color:var(--accent-amber)">●</span> TELEMETRY STALLED';
            } else {
                this.coreRecordingBadge.innerHTML = '<span style="color:var(--accent-amber)">●</span> AGENT STANDBY';
            }
        }

        const deviceId = statusData.device_id || 'UNREGISTERED';
        const intervalSec = Number(statusData.sampling_interval || 1.0);
        const syncPending = statusData.sync_queue ? statusData.sync_queue.pending : 0;
        const bufWindow = statusData.buffer_window_seconds || 300;
        const bufSamples = statusData.buffer_samples || 0;
        const watched = statusData.watched_processes || [];

        if (this.diagDeviceId) this.diagDeviceId.innerText = deviceId;
        if (this.diagSamplingRate) {
            this.diagSamplingRate.innerText = `${intervalSec.toFixed(1)}s · Sync Queue: ${syncPending} pending`;
        }
        if (this.pulseSamplingRate) {
            this.pulseSamplingRate.innerText = recordingActive
                ? `SAMPLING ${Math.round(intervalSec * 1000)}ms`
                : 'STANDBY // NO LIVE TELEMETRY';
        }
        if (this.sysAgentStatus) this.sysAgentStatus.innerText = agentStatusText;
        if (this.sysDeviceId) this.sysDeviceId.innerText = deviceId;
        if (this.sysSamplingRate) this.sysSamplingRate.innerText = `${intervalSec.toFixed(1)}s (${Math.round(intervalSec * 1000)}ms)`;
        if (this.sysBufferInfo) this.sysBufferInfo.innerText = `${bufSamples} samples / ${bufWindow}s window`;
        if (this.sysWatchedProcs) {
            this.sysWatchedProcs.innerText = watched.length > 0 ? watched.join(', ') : 'None configured';
        }
        if (this.sysSyncPending) {
            const syncTotal = statusData.sync_queue ? statusData.sync_queue.total : 0;
            this.sysSyncPending.innerText = `${syncPending} pending (${syncTotal} buffered)`;
        }

        // Current Telemetry
        const metrics = statusData.current_metrics || {};
        const cpu = Number(metrics.cpu_percent || 0);
        const mem = Number(metrics.memory_percent || 0);
        const disk = Number(metrics.disk_percent || 0);

        if (this.cpuValEl) this.cpuValEl.innerText = `${cpu.toFixed(1)}%`;
        if (this.cpuBarEl) {
            this.cpuBarEl.style.width = `${Math.min(100, cpu)}%`;
            this.cpuBarEl.className = 'meter-bar-fill ' + (cpu >= 95 ? 'critical' : cpu >= 85 ? 'warning' : '');
        }

        if (this.memValEl) this.memValEl.innerText = `${mem.toFixed(1)}%`;
        if (this.memBarEl) {
            this.memBarEl.style.width = `${Math.min(100, mem)}%`;
            this.memBarEl.className = 'meter-bar-fill ' + (mem >= 92 ? 'critical' : mem >= 85 ? 'warning' : '');
        }

        if (this.diskValEl) this.diskValEl.innerText = `${disk.toFixed(1)}%`;
        if (this.diskBarEl) {
            this.diskBarEl.style.width = `${Math.min(100, disk)}%`;
            this.diskBarEl.className = 'meter-bar-fill ' + (disk >= 96 ? 'critical' : disk >= 90 ? 'warning' : '');
        }

        if (this.netSentEl) this.netSentEl.innerText = this.formatBytes(metrics.net_sent || 0) + '/s';
        if (this.netRecvEl) this.netRecvEl.innerText = this.formatBytes(metrics.net_recv || 0) + '/s';

        // Update Ring offset based on CPU load
        if (this.ringProgress) {
            const maxOffset = 880;
            const offset = maxOffset - (maxOffset * (Math.min(100, cpu) / 100));
            this.ringProgress.style.strokeDashoffset = offset;
        }

        // Last incident summary
        if (this.lastIncidentTimeEl) {
            this.lastIncidentTimeEl.innerText = statusData.last_incident
                ? statusData.last_incident.formatted_time
                : 'NONE';
        }
    },

    updateIncidentsList(incidents) {
        if (!this.recentIncidentsList) return;
        if (!incidents || incidents.length === 0) {
            this.recentIncidentsList.innerHTML = '<div class="empty-state-text">No incidents recorded yet.</div>';
            return;
        }

        let html = '';
        incidents.slice(0, 3).forEach(inc => {
            const isSim = Boolean(inc.is_simulated);
            const verification = (inc.verification_status || (isSim ? 'SIMULATED' : 'SUSPECTED')).toUpperCase();
            const cardClass = isSim
                ? 'simulated-card'
                : (verification === 'OBSERVED' ? 'observed-card' : (verification === 'SUSPECTED' ? 'suspected-card' : ''));
            const safeId = this.escapeHtml(inc.id);

            html += `
                <div class="incident-card-sm ${cardClass}">
                    <div class="inc-card-head">
                        <span class="inc-card-id">${safeId}</span>
                        <span class="inc-card-time">${this.escapeHtml(inc.formatted_time)}</span>
                    </div>
                    <div class="inc-meta-pills">
                        ${this.renderIncidentBadges(inc)}
                    </div>
                    <div class="inc-card-title">${this.escapeHtml(inc.title)}</div>
                    <button class="btn-investigate" onclick="App.openIncident('${safeId.replace(/'/g, "\\'")}')">
                        [ INVESTIGATE ]
                    </button>
                </div>
            `;
        });
        this.recentIncidentsList.innerHTML = html;
    },

    formatBytes(bytes) {
        if (!bytes || bytes <= 0) return '0 B';
        const k = 1024;
        const sizes = ['B', 'KB', 'MB', 'GB'];
        const i = Math.min(sizes.length - 1, Math.floor(Math.log(bytes) / Math.log(k)));
        return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
    }
};
