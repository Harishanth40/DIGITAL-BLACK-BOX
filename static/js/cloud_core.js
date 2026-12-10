/* ==========================================================================
   DIGITAL BLACK BOX — SHARED CLOUD DASHBOARD CORE
   Handles CSRF, local timezone formatting, 60s visibility-aware auto-refresh,
   offline/error banners, and the Cloud 5-Minute Incident Time Machine Modal.
   ========================================================================== */

const CloudCore = {
    csrfToken: '',
    refreshIntervalSec: 60,
    countdown: 60,
    autoPaused: false,
    timerId: null,
    refreshHandler: null,
    lastRefreshAt: Date.now(),

    init() {
        this.csrfToken = document.body.dataset.csrf || '';

        // Display user's local timezone cleanly in sidebar
        const tzEl = document.getElementById('cloud-tz-label');
        if (tzEl) {
            try {
                tzEl.innerText = Intl.DateTimeFormat().resolvedOptions().timeZone || 'LOCAL';
            } catch (_) {
                tzEl.innerText = 'LOCAL';
            }
        }

        // Responsive sidebar toggle
        const sidebar = document.getElementById('cloud-sidebar');
        const backdrop = document.getElementById('sidebar-backdrop');
        const menuBtn = document.getElementById('btn-mobile-menu');
        const closeSidebar = () => {
            if (sidebar) sidebar.classList.remove('open');
            if (backdrop) backdrop.classList.remove('open');
        };
        if (menuBtn && sidebar && backdrop) {
            menuBtn.addEventListener('click', () => {
                sidebar.classList.toggle('open');
                backdrop.classList.toggle('open');
            });
            backdrop.addEventListener('click', closeSidebar);
        }

        // Refresh controls
        const refreshBtn = document.getElementById('btn-cloud-refresh-now');
        if (refreshBtn) {
            refreshBtn.addEventListener('click', () => this.triggerRefresh());
        }
        const retryBtn = document.getElementById('btn-offline-retry');
        if (retryBtn) {
            retryBtn.addEventListener('click', () => this.triggerRefresh());
        }
        const pill = document.getElementById('cloud-refresh-pill');
        if (pill) {
            pill.addEventListener('click', () => {
                this.autoPaused = !this.autoPaused;
                this.updateRefreshPill();
            });
        }

        // Pause auto-refresh in hidden tabs to protect Supabase Free-tier quota
        document.addEventListener('visibilitychange', () => {
            this.updateRefreshPill();
            if (!document.hidden && !this.autoPaused) {
                const elapsedSec = (Date.now() - this.lastRefreshAt) / 1000;
                if (elapsedSec >= this.refreshIntervalSec) {
                    this.triggerRefresh();
                }
            }
        });

        // Shared incident modal close button
        const closeModalBtn = document.getElementById('btn-close-incident-modal');
        if (closeModalBtn) {
            closeModalBtn.addEventListener('click', () => {
                const modal = document.getElementById('cloud-incident-modal');
                if (modal) modal.style.display = 'none';
            });
        }

        this.startAutoRefreshTimer();
    },

    registerRefresh(fn) {
        this.refreshHandler = fn;
        this.countdown = this.refreshIntervalSec;
        this.lastRefreshAt = Date.now();
        this.updateRefreshPill();
    },

    startAutoRefreshTimer() {
        if (this.timerId) clearInterval(this.timerId);
        this.timerId = setInterval(() => {
            if (this.autoPaused || document.hidden || !this.refreshHandler) {
                this.updateRefreshPill();
                return;
            }
            this.countdown -= 1;
            if (this.countdown <= 0) {
                this.triggerRefresh();
            } else {
                this.updateRefreshPill();
            }
        }, 1000);
    },

    updateRefreshPill() {
        const pill = document.getElementById('cloud-refresh-pill');
        const lbl = document.getElementById('cloud-refresh-label');
        if (!pill || !lbl) return;
        if (this.autoPaused) {
            pill.classList.add('paused');
            lbl.innerText = 'AUTO PAUSED';
        } else if (document.hidden) {
            pill.classList.add('paused');
            lbl.innerText = 'BG PAUSED';
        } else {
            pill.classList.remove('paused');
            lbl.innerText = `AUTO ${this.countdown}s`;
        }
    },

    async triggerRefresh() {
        this.countdown = this.refreshIntervalSec;
        this.lastRefreshAt = Date.now();
        this.updateRefreshPill();
        if (typeof this.refreshHandler === 'function') {
            await this.refreshHandler();
        }
    },

    setOfflineBanner(visible) {
        const el = document.getElementById('cloud-offline-banner');
        if (el) el.style.display = visible ? 'flex' : 'none';
    },

    async apiFetch(url, opts = {}) {
        const method = (opts.method || 'GET').toUpperCase();
        const headers = Object.assign({ Accept: 'application/json' }, opts.headers || {});
        const fetchOpts = Object.assign({}, opts, { method, headers });
        if (method !== 'GET' && method !== 'HEAD') {
            headers['X-CSRF-Token'] = this.csrfToken || document.body?.dataset?.csrf || '';
            if (fetchOpts.body && typeof fetchOpts.body === 'object' && !(fetchOpts.body instanceof FormData)) {
                headers['Content-Type'] = 'application/json';
                fetchOpts.body = JSON.stringify(fetchOpts.body);
            } else if (
                typeof fetchOpts.body === 'string' &&
                !headers['Content-Type'] &&
                !headers['content-type']
            ) {
                const trimmed = fetchOpts.body.trim();
                if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
                    headers['Content-Type'] = 'application/json';
                }
            }
        }
        try {
            const res = await fetch(url, fetchOpts);
            this.setOfflineBanner(false);
            if (res.status === 401) {
                window.location.href = `/auth/login?next=${encodeURIComponent(window.location.pathname)}`;
                throw new Error('Session expired. Redirecting to sign in...');
            }
            const data = await res.json().catch(() => ({}));
            if (!res.ok) {
                throw new Error(data.error || `Request failed (HTTP ${res.status})`);
            }
            return data;
        } catch (err) {
            if (err instanceof TypeError) {
                this.setOfflineBanner(true);
                throw new Error('Network unavailable. Check your internet connection.');
            }
            throw err;
        }
    },

    esc(str) {
        return String(str == null ? '' : str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    },

    formatLocalDateTime(isoStr) {
        if (!isoStr) return 'Never';
        const d = new Date(isoStr);
        if (Number.isNaN(d.getTime())) return String(isoStr);
        return d.toLocaleString(undefined, {
            year: 'numeric',
            month: 'short',
            day: '2-digit',
            hour: '2-digit',
            minute: '2-digit',
            second: '2-digit',
            hour12: false
        });
    },

    formatUtcTime(isoStr) {
        if (!isoStr) return '--';
        const d = new Date(isoStr);
        if (Number.isNaN(d.getTime())) return '--';
        return d.toISOString().slice(11, 19);
    },

    formatUtcDateTime(isoStr) {
        if (!isoStr) return '--';
        const d = new Date(isoStr);
        if (Number.isNaN(d.getTime())) return '--';
        return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
    },

    formatAge(seconds) {
        if (seconds == null || Number.isNaN(Number(seconds))) return 'Never';
        const s = Math.max(0, Math.round(Number(seconds)));
        if (s < 60) return `${s}s ago`;
        if (s < 3600) return `${Math.floor(s / 60)}m ago`;
        if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
        return `${Math.floor(s / 86400)}d ago`;
    },

    formatBytes(bytes) {
        const b = Number(bytes || 0);
        if (b <= 0) return '0 B';
        const units = ['B', 'KB', 'MB', 'GB'];
        const idx = Math.min(units.length - 1, Math.floor(Math.log(b) / Math.log(1024)));
        return `${(b / Math.pow(1024, idx)).toFixed(1)} ${units[idx]}`;
    },

    connectivityLabel(status) {
        switch ((status || '').toUpperCase()) {
            case 'ONLINE': return 'ONLINE';
            case 'DEGRADED': return 'DEGRADED';
            case 'OFFLINE': return 'OFFLINE';
            case 'NEVER_SEEN': return 'AWAITING SYNC';
            case 'REVOKED': return 'REVOKED';
            default: return status || 'UNKNOWN';
        }
    },

    freshnessLabel(status) {
        switch ((status || '').toUpperCase()) {
            case 'FRESH': return 'FRESH TELEMETRY';
            case 'HISTORICAL': return 'HISTORICAL TELEMETRY';
            default: return 'TELEMETRY UNAVAILABLE';
        }
    },

    verificationLabel(ver) {
        switch ((ver || '').toUpperCase()) {
            case 'CONFIRMED': return 'CONFIRMED FAILURE';
            case 'OBSERVED': return 'OBSERVED EXIT';
            case 'SUSPECTED': return 'SUSPECTED ANOMALY';
            default: return ver || 'SUSPECTED';
        }
    },

    async openIncidentModal(incidentId) {
        const modal = document.getElementById('cloud-incident-modal');
        const body = document.getElementById('cloud-incident-modal-body');
        if (!modal || !body) return;
        modal.style.display = 'flex';
        body.innerHTML = '<div class="state-box loading-state">Loading cloud 5-minute incident snapshot...</div>';

        try {
            const data = await this.apiFetch(`/api/cloud/incidents/${encodeURIComponent(incidentId)}`);
            const inc = data.incident || {};
            const snap = data.snapshot || {};
            const events = Array.isArray(data.events) ? data.events : [];
            const series = Array.isArray(snap.telemetry_series) ? snap.telemetry_series : [];

            const ver = (inc.verification_status || 'SUSPECTED').toUpperCase();
            const devLabel = data.device_label || inc.device_id || 'Device';

            body.innerHTML = `
                <div class="incident-reconstruction-header shadow-box" style="padding:1rem 1.25rem;">
                    <div class="header-main-info">
                        <div class="inc-badge-row">
                            <span class="inc-id-badge">${this.esc(inc.local_incident_id || inc.id)}</span>
                            <span class="status-pill ${this.esc(inc.severity)}">${this.esc(inc.severity)}</span>
                            <span class="verification-tag ${this.esc(ver)}">${this.esc(this.verificationLabel(ver))}</span>
                            <a class="console-btn nav-link-btn" style="margin-left:auto;" href="/cloud/incidents/${encodeURIComponent(incidentId)}">OPEN FULL INVESTIGATION →</a>
                        </div>
                        <h2 class="inc-title" style="font-size:1.15rem;">${this.esc(inc.title)}</h2>
                        <div class="inc-timestamp-str">
                            DEVICE: ${this.esc(devLabel)} · OCCURRED (LOCAL): ${this.esc(this.formatLocalDateTime(inc.occurred_at))}
                        </div>
                    </div>
                </div>

                <div class="state-box">${this.esc(inc.summary)}</div>

                <div class="time-machine-bar shadow-box">
                    <div class="tm-title">
                        <span>⏱ CLOUD 5-MINUTE TIME MACHINE SCRUBBER</span>
                        <span class="tm-subtitle">${series.length} recorded pre-incident samples · Peaks: CPU ${this.esc(snap.cpu_peak || 0)}% · RAM ${this.esc(snap.memory_peak || 0)}% · Disk ${this.esc(snap.disk_peak || 0)}%</span>
                    </div>
                    <div class="scrubber-control-row">
                        <input type="range" id="cloud-tm-slider" min="0" max="300" value="300" step="1" style="flex:1; accent-color:var(--accent-amber);">
                    </div>
                    <div class="scrub-reading-display">
                        <div class="scrub-item"><span class="lbl">OFFSET:</span><span class="val highlighted" id="cloud-tm-offset">0s</span></div>
                        <div class="scrub-item"><span class="lbl">CLOCK:</span><span class="val" id="cloud-tm-clock">--</span></div>
                        <div class="scrub-item"><span class="lbl">CPU:</span><span class="val" id="cloud-tm-cpu">--</span></div>
                        <div class="scrub-item"><span class="lbl">RAM:</span><span class="val" id="cloud-tm-ram">--</span></div>
                    </div>
                </div>

                <div class="cloud-two-col">
                    <div class="shadow-box">
                        <div class="panel-header"><span class="panel-icon">⬡</span> TIMELINE EVENTS (${events.length})</div>
                        <div class="table-scroll">
                            <table class="proc-table">
                                <thead><tr><th>TIME</th><th>OFFSET</th><th>CATEGORY</th><th>EVENT</th></tr></thead>
                                <tbody>
                                    ${events.length === 0
                                        ? '<tr><td colspan="4" class="state-cell">No timeline events attached.</td></tr>'
                                        : events.map(ev => `
                                            <tr>
                                                <td>${this.esc(ev.event_time)}</td>
                                                <td>T${this.esc(ev.offset_seconds)}s</td>
                                                <td>${this.esc(ev.category)}</td>
                                                <td>${this.esc(ev.message)}</td>
                                            </tr>
                                        `).join('')}
                                </tbody>
                            </table>
                        </div>
                    </div>

                    <div style="display:flex; flex-direction:column; gap:1rem;">
                        <div class="shadow-box">
                            <div class="panel-header"><span class="panel-icon">🔍</span> TOP PROCESSES AT SCRUB OFFSET</div>
                            <table class="proc-table">
                                <thead><tr><th>PID</th><th>PROCESS</th><th>CPU %</th><th>MEM %</th></tr></thead>
                                <tbody id="cloud-tm-procs">
                                    <tr><td colspan="4" class="state-cell">Move scrubber to inspect recorded processes.</td></tr>
                                </tbody>
                            </table>
                        </div>
                        <div class="shadow-box">
                            <div class="panel-header"><span class="panel-icon">🕸</span> OBSERVED EVENT RELATIONSHIP MAP</div>
                            <div class="map-disclaimer"><span class="warn-badge">NOTICE:</span> Events observed near failure window. Does not establish definitive root cause.</div>
                            <div class="svg-map-viewport" id="cloud-modal-rel-map"></div>
                        </div>
                    </div>
                </div>
            `;

            // Render relationship map using existing forensic SVG renderer
            if (typeof RelationshipMap !== 'undefined' && snap.relationship_map) {
                const prevContainer = RelationshipMap.container;
                RelationshipMap.container = document.getElementById('cloud-modal-rel-map');
                RelationshipMap.render(snap.relationship_map);
                RelationshipMap.container = prevContainer;
            }

            // Wire scrubber over real cloud snapshot samples
            const slider = document.getElementById('cloud-tm-slider');
            const scrub = (val) => {
                const targetOffset = -300 + Number(val);
                document.getElementById('cloud-tm-offset').innerText = `${targetOffset}s`;
                if (series.length === 0) {
                    document.getElementById('cloud-tm-clock').innerText = 'NO SAMPLES';
                    document.getElementById('cloud-tm-cpu').innerText = '--';
                    document.getElementById('cloud-tm-ram').innerText = '--';
                    return;
                }
                let best = series[series.length - 1];
                let minDiff = Infinity;
                series.forEach(s => {
                    const diff = Math.abs(Number(s.offset_seconds || 0) - targetOffset);
                    if (diff < minDiff) {
                        minDiff = diff;
                        best = s;
                    }
                });
                document.getElementById('cloud-tm-clock').innerText = best.formatted_time || '--';
                document.getElementById('cloud-tm-cpu').innerText = `${best.cpu_percent ?? '--'}%`;
                document.getElementById('cloud-tm-ram').innerText = `${best.memory_percent ?? '--'}%`;

                const procs = Array.isArray(best.processes) ? best.processes : [];
                const tbody = document.getElementById('cloud-tm-procs');
                if (tbody) {
                    tbody.innerHTML = procs.length === 0
                        ? '<tr><td colspan="4" class="state-cell">No processes recorded at this sample.</td></tr>'
                        : procs.map(p => `
                            <tr>
                                <td>${this.esc(p.pid)}</td>
                                <td>${this.esc(p.name)}</td>
                                <td style="color:var(--accent-cyan);">${this.esc(p.cpu)}%</td>
                                <td>${this.esc(p.mem)}%</td>
                            </tr>
                        `).join('');
                }
            };
            if (slider) {
                slider.addEventListener('input', (e) => scrub(e.target.value));
                scrub(300);
            }
        } catch (err) {
            body.innerHTML = `<div class="state-box error-state">${this.esc(err.message)}</div>`;
        }
    }
};

document.addEventListener('DOMContentLoaded', () => CloudCore.init());
