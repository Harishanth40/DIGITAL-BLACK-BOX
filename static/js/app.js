/* ==========================================================================
   DIGITAL BLACK BOX - MASTER APPLICATION CONTROLLER & CLIENT FALLBACK ENGINE
   ========================================================================== */

const App = {
    activeTab: 'core',
    pollInterval: null,
    currentIncidentId: null,
    localEvents: [],
    localIncidents: [],
    localReports: [],
    startTime: Date.now(),
    incidentsOriginFilter: 'ALL',
    incidentsVerificationFilter: 'ALL',
    lastIncidentSignature: null,

    init() {
        // Initialize child modules
        CoreVisualizer.init();
        PulseEngine.init();
        StreamEngine.init();
        RelationshipMap.init();
        ReconstructionEngine.init();

        this.setupNavigation();
        this.setupButtons();
        this.setupIncidentFilters();

        // Initial fetch
        this.fetchStatus();
        this.fetchIncidents();

        // Continuous telemetry polling loop (1000ms)
        this.pollInterval = setInterval(() => {
            this.fetchStatus();
            if (this.activeTab === 'stream') {
                this.fetchStream();
            } else if (this.activeTab === 'incidents') {
                this.fetchIncidentsArchive();
            }
        }, 1000);
    },

    escapeHtml(str) {
        return String(str == null ? '' : str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    },

    formatFullDate(ms) {
        const d = new Date(ms);
        const pad = (n) => String(n).padStart(2, '0');
        return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
    },

    formatClockTime(ms) {
        const d = new Date(ms);
        const pad = (n) => String(n).padStart(2, '0');
        return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
    },

    setupNavigation() {
        const navBtns = document.querySelectorAll('.nav-btn');
        navBtns.forEach(btn => {
            btn.addEventListener('click', () => {
                const tabTarget = btn.getAttribute('data-tab');
                this.switchTab(tabTarget);
            });
        });
    },

    setupIncidentFilters() {
        const originEl = document.getElementById('incidents-origin-filter');
        const verEl = document.getElementById('incidents-verification-filter');
        if (originEl) {
            originEl.addEventListener('change', (e) => {
                this.incidentsOriginFilter = e.target.value;
                this.fetchIncidentsArchive();
            });
        }
        if (verEl) {
            verEl.addEventListener('change', (e) => {
                this.incidentsVerificationFilter = e.target.value;
                this.fetchIncidentsArchive();
            });
        }
    },

    switchTab(tabName) {
        this.activeTab = tabName;

        document.querySelectorAll('.nav-btn').forEach(b => {
            b.classList.toggle('active', b.getAttribute('data-tab') === tabName);
        });

        document.querySelectorAll('.tab-content').forEach(c => {
            c.classList.toggle('active', c.id === `tab-${tabName}`);
        });

        if (tabName === 'stream') {
            this.fetchStream();
        } else if (tabName === 'incidents') {
            this.fetchIncidentsArchive();
        } else if (tabName === 'reports') {
            this.fetchReportsArchive();
        }
    },

    setupButtons() {
        const simBtn = document.getElementById('btn-run-simulation');
        if (simBtn) {
            simBtn.addEventListener('click', () => {
                this.runSimulation();
            });
        }

        const emptyIncBtn = document.getElementById('btn-empty-open-incidents');
        if (emptyIncBtn) {
            emptyIncBtn.addEventListener('click', () => {
                this.switchTab('incidents');
            });
        }

        const emptySimBtn = document.getElementById('btn-empty-run-simulation');
        if (emptySimBtn) {
            emptySimBtn.addEventListener('click', () => {
                this.runSimulation();
            });
        }

        const genReportBtn = document.getElementById('btn-generate-report');
        if (genReportBtn) {
            genReportBtn.addEventListener('click', () => {
                if (this.currentIncidentId) {
                    this.generateReport(this.currentIncidentId);
                }
            });
        }

        const closeReportBtn = document.getElementById('btn-close-report');
        if (closeReportBtn) {
            closeReportBtn.addEventListener('click', () => {
                document.getElementById('report-modal').style.display = 'none';
            });
        }

        const printReportBtn = document.getElementById('btn-print-report');
        if (printReportBtn) {
            printReportBtn.addEventListener('click', () => {
                window.print();
            });
        }
    },

    async fetchStatus() {
        try {
            const res = await fetch('/api/status');
            if (!res.ok) throw new Error('API offline');
            const data = await res.json();
            CoreVisualizer.update(data);
            if (data.recording_active && data.current_metrics && !data.current_metrics.stale) {
                PulseEngine.pushSample(data.current_metrics.cpu_percent || 0);
            } else {
                PulseEngine.pushSample(0);
            }

            const sig = `${data.total_incidents || 0}:${data.last_incident ? data.last_incident.id : ''}`;
            if (sig !== this.lastIncidentSignature) {
                this.lastIncidentSignature = sig;
                this.fetchIncidents();
            }
        } catch (err) {
            // Client-side Fallback for Static Host / GitHub Pages
            this.updateClientFallbackStatus();
        }
    },

    updateClientFallbackStatus() {
        const durationSec = Math.floor((Date.now() - this.startTime) / 1000);
        const h = String(Math.floor(durationSec / 3600)).padStart(2, '0');
        const m = String(Math.floor((durationSec % 3600) / 60)).padStart(2, '0');
        const s = String(durationSec % 60).padStart(2, '0');

        const cpu = Math.min(99, Math.max(12, 35 + Math.sin(Date.now() / 2000) * 20 + Math.random() * 8));
        const mem = Math.min(95, Math.max(40, 62 + Math.cos(Date.now() / 5000) * 10));
        const disk = 42.5;

        PulseEngine.pushSample(cpu);

        const statusData = {
            status: 'ONLINE',
            agent_status: 'STATIC DEMO MODE',
            recording_active: true,
            telemetry_fresh: true,
            device_id: 'STATIC-DEMO-NODE',
            sampling_interval: 1.0,
            buffer_window_seconds: 300,
            buffer_samples: Math.min(300, durationSec),
            watched_processes: [],
            sync_queue: { pending: 0, synced: 0, failed: 0, total: 0 },
            uptime_seconds: durationSec,
            recording_duration: `${h}:${m}:${s}`,
            total_events: Math.max(12, this.localEvents.length + Math.floor(durationSec * 1.2)),
            total_incidents: this.localIncidents.length,
            current_metrics: {
                cpu_percent: cpu,
                memory_percent: mem,
                disk_percent: disk,
                net_sent: Math.floor(1200 + Math.random() * 800),
                net_recv: Math.floor(2400 + Math.random() * 1200)
            },
            last_incident: this.localIncidents.length > 0 ? this.localIncidents[0] : null
        };

        CoreVisualizer.update(statusData);
    },

    async fetchStream() {
        try {
            const cat = encodeURIComponent(StreamEngine.filterCategory || 'ALL');
            const origin = encodeURIComponent(StreamEngine.filterOrigin || 'ALL');
            const res = await fetch(`/api/stream?limit=100&category=${cat}&origin=${origin}`);
            if (!res.ok) throw new Error('API offline');
            const data = await res.json();
            StreamEngine.renderEvents(data.events || []);
        } catch (err) {
            if (this.localEvents.length === 0) {
                const now = Date.now();
                this.localEvents = [
                    { id: 1, formatted_time: this.formatClockTime(now) + '.102', severity: 'INFO', category: 'SYS.INIT', is_simulated: true, message: 'Digital Black Box Static Demo Mode initialized.' }
                ];
            }
            StreamEngine.renderEvents(this.localEvents);
        }
    },

    async fetchIncidents() {
        try {
            const res = await fetch('/api/incidents');
            if (!res.ok) throw new Error('API offline');
            const data = await res.json();
            CoreVisualizer.updateIncidentsList(data.incidents || []);
        } catch (err) {
            CoreVisualizer.updateIncidentsList(this.localIncidents);
        }
    },

    async fetchIncidentsArchive() {
        try {
            const origin = encodeURIComponent(this.incidentsOriginFilter || 'ALL');
            const ver = encodeURIComponent(this.incidentsVerificationFilter || 'ALL');
            const res = await fetch(`/api/incidents?origin=${origin}&verification=${ver}`);
            if (!res.ok) throw new Error('API offline');
            const data = await res.json();
            this.renderIncidentsGrid(data.incidents || []);
        } catch (err) {
            this.renderIncidentsGrid(this.localIncidents);
        }
    },

    renderIncidentsGrid(incidents) {
        const grid = document.getElementById('incidents-archive-grid');
        if (!grid) return;

        if (!incidents || incidents.length === 0) {
            grid.innerHTML = '<div class="empty-state-text">No recorded incidents matching current filters. Run the standalone agent (`python -m agent`) or click "[ RUN SIMULATED INCIDENT ]" above.</div>';
            return;
        }

        let html = '';
        incidents.forEach(inc => {
            const isSim = Boolean(inc.is_simulated);
            const verification = (inc.verification_status || (isSim ? 'SIMULATED' : 'SUSPECTED')).toUpperCase();
            const cardClass = isSim
                ? 'simulated-card'
                : (verification === 'OBSERVED' ? 'observed-card' : (verification === 'SUSPECTED' ? 'suspected-card' : ''));
            const safeId = this.escapeHtml(inc.id);

            html += `
                <div class="incident-card-sm ${cardClass}" style="background:#11161d; padding:1.25rem;">
                    <div class="inc-card-head">
                        <span class="inc-card-id">${safeId}</span>
                        <span class="inc-card-time">${this.escapeHtml(inc.formatted_time)}</span>
                    </div>
                    <div class="inc-meta-pills">
                        ${CoreVisualizer.renderIncidentBadges(inc)}
                    </div>
                    <div class="inc-card-title" style="margin:0.5rem 0;">${this.escapeHtml(inc.title)}</div>
                    <div style="font-family:var(--font-mono); font-size:0.75rem; color:var(--text-muted);">${this.escapeHtml(inc.summary)}</div>
                    <button class="btn-investigate" style="margin-top:1rem;" onclick="App.openIncident('${safeId.replace(/'/g, "\\'")}')">
                        [ RECONSTRUCT INCIDENT ]
                    </button>
                </div>
            `;
        });
        grid.innerHTML = html;
    },

    async fetchReportsArchive() {
        const container = document.getElementById('reports-view-container');
        if (!container) return;

        try {
            const res = await fetch('/api/reports');
            if (!res.ok) throw new Error('API offline');
            const data = await res.json();
            this.renderReportsArchive(data.reports || []);
        } catch (err) {
            this.renderReportsArchive(this.localReports);
        }
    },

    renderReportsArchive(reports) {
        const container = document.getElementById('reports-view-container');
        if (!container) return;

        if (!reports || reports.length === 0) {
            container.innerHTML = '<div class="empty-state-text" style="padding:1.5rem;">Select an incident from Reconstruction Mode and click "[ GENERATE BLACK BOX REPORT ]" to format an official forensic report.</div>';
            return;
        }

        let html = '<div class="reports-archive-grid">';
        reports.forEach(item => {
            const rpt = item.data || item;
            const isSim = Boolean(rpt.is_simulated || item.is_simulated);
            const verification = (rpt.verification_status || (isSim ? 'SIMULATED' : 'SUSPECTED')).toUpperCase();
            const safeIncId = this.escapeHtml(rpt.incident_id || item.incident_id);
            const cardClass = isSim ? 'simulated-card' : (verification === 'OBSERVED' ? 'observed-card' : (verification === 'SUSPECTED' ? 'suspected-card' : ''));

            html += `
                <div class="incident-card-sm ${cardClass}" style="background:#11161d; padding:1.25rem;">
                    <div class="inc-card-head">
                        <span class="inc-card-id">${this.escapeHtml(rpt.report_id || item.report_id)}</span>
                        <span class="inc-card-time">${this.escapeHtml(item.generated_at || rpt.generated_at || '')}</span>
                    </div>
                    <div class="inc-meta-pills">
                        ${CoreVisualizer.renderIncidentBadges({ is_simulated: isSim, verification_status: verification })}
                    </div>
                    <div class="inc-card-title" style="margin:0.5rem 0;">${this.escapeHtml(rpt.incident_title || safeIncId)}</div>
                    <div style="font-family:var(--font-mono); font-size:0.75rem; color:var(--text-muted);">
                        Incident: ${safeIncId} · Device: ${this.escapeHtml(rpt.black_box_id || item.device_id || 'LOCAL')}
                    </div>
                    <button class="btn-investigate" style="margin-top:1rem;" onclick="App.generateReport('${safeIncId.replace(/'/g, "\\'")}')">
                        [ VIEW REPORT ]
                    </button>
                </div>
            `;
        });
        html += '</div>';
        container.innerHTML = html;
    },

    async openIncident(incidentId) {
        try {
            const res = await fetch(`/api/reconstruct/${encodeURIComponent(incidentId)}`);
            if (!res.ok) throw new Error('API offline');
            const data = await res.json();
            this.currentIncidentId = incidentId;
            ReconstructionEngine.loadIncident(data);
            this.switchTab('reconstruction');
        } catch (err) {
            const inc = this.localIncidents.find(i => i.id === incidentId);
            if (inc) {
                this.currentIncidentId = incidentId;
                const payload = {
                    incident: inc,
                    telemetry_series: (inc.metrics_snapshot && inc.metrics_snapshot.history) || [],
                    timeline: inc.timeline || [],
                    relationship_map: inc.relationship_map || {}
                };
                ReconstructionEngine.loadIncident(payload);
                this.switchTab('reconstruction');
            }
        }
    },

    async runSimulation() {
        const simBtn = document.getElementById('btn-run-simulation');
        if (simBtn) simBtn.innerText = '⚡ [ EXECUTING SIMULATION... ]';

        try {
            const res = await fetch('/api/simulate', { method: 'POST' });
            if (!res.ok) throw new Error('API offline');
            const data = await res.json();
            if (simBtn) simBtn.innerText = '⚡ [ RUN SIMULATED INCIDENT ]';
            if (data.incident) {
                this.lastIncidentSignature = null;
                this.fetchIncidents();
                this.openIncident(data.incident.id);
            }
        } catch (err) {
            setTimeout(() => {
                if (simBtn) simBtn.innerText = '⚡ [ RUN SIMULATED INCIDENT ]';
                const inc = this.generateClientSimulationPayload();
                this.localIncidents.unshift(inc);
                this.fetchIncidents();
                this.openIncident(inc.id);
            }, 500);
        }
    },

    generateClientSimulationPayload() {
        const now = Date.now();
        const incId = `SIM-${Math.floor(1000 + Math.random() * 9000)}`;
        const dateStr = this.formatFullDate(now);

        const preMetrics = [];
        for (let tOff = 300; tOff >= 0; tOff -= 5) {
            const tStamp = now - (tOff * 1000);
            const tFmt = this.formatClockTime(tStamp);
            const prog = (300 - tOff) / 300.0;

            let cpu, mem, net, procName;
            if (prog < 0.4) {
                cpu = 20 + Math.random() * 10;
                mem = 48 + Math.random() * 5;
                net = 1200;
                procName = 'browser_sim.exe';
            } else if (prog < 0.7) {
                cpu = 45 + (prog - 0.4) * 100;
                mem = 60 + (prog - 0.4) * 80;
                net = 5400;
                procName = 'render_worker.exe';
            } else {
                cpu = Math.min(100, 88 + (prog - 0.7) * 40);
                mem = Math.min(99.5, 82 + (prog - 0.7) * 55);
                net = Math.max(0, 1200 * (1.0 - (prog - 0.7) * 3));
                procName = 'render_worker.exe [DEADLOCK]';
            }

            preMetrics.push({
                timestamp: tStamp / 1000,
                offset_seconds: -tOff,
                formatted_time: tFmt,
                cpu_percent: Math.round(cpu * 10) / 10,
                memory_percent: Math.round(mem * 10) / 10,
                disk_percent: 42.5,
                net_sent: Math.floor(net),
                net_recv: Math.floor(net * 1.5),
                processes: [
                    { pid: 4812, name: procName, cpu: Math.round(cpu * 0.9 * 10) / 10, mem: Math.round(mem * 0.5 * 10) / 10 },
                    { pid: 1024, name: 'system_core.exe', cpu: 4.2, mem: 3.1 },
                    { pid: 2108, name: 'network_daemon.exe', cpu: 2.1, mem: 1.8 }
                ]
            });
        }

        const timelineEvents = [
            { timestamp: this.formatClockTime(now - 300000), offset: -300, category: 'APPLICATION', event: 'Render Worker Process Initialized (PID: 4812)', severity: 'INFO' },
            { timestamp: this.formatClockTime(now - 210000), offset: -210, category: 'RESOURCE', event: 'Memory Leak Detected: Heap ↑ 72%', severity: 'WARN' },
            { timestamp: this.formatClockTime(now - 140000), offset: -140, category: 'RESOURCE', event: 'Memory Saturation Threshold Reached ↑ 88%', severity: 'WARN' },
            { timestamp: this.formatClockTime(now - 75000), offset: -75, category: 'NETWORK', event: 'Socket Connection Timeout / Packet Loss Detected', severity: 'WARN' },
            { timestamp: this.formatClockTime(now - 35000), offset: -35, category: 'RESOURCE', event: 'CPU Thermal/Throttling Spike ↑ 96%', severity: 'CRITICAL' },
            { timestamp: this.formatClockTime(now - 15000), offset: -15, category: 'APPLICATION', event: 'Process PID 4812 Unresponsive / Thread Deadlock', severity: 'CRITICAL' },
            { timestamp: this.formatClockTime(now), offset: 0, category: 'SYS.FAILURE', event: 'APPLICATION FAILURE: Simulated Core Dump Captured', severity: 'CRITICAL' }
        ];

        const relMap = {
            title: 'OBSERVED EVENT RELATIONSHIP GRAPH',
            disclaimer: 'Events observed near failure window. Does not establish definitive root cause.',
            nodes: [
                { id: 'n1', label: 'MEMORY LEAK', category: 'RESOURCE', severity: 'WARN' },
                { id: 'n2', label: 'NETWORK TIMEOUT', category: 'NETWORK', severity: 'WARN' },
                { id: 'n3', label: 'HIGH CPU SATURATION', category: 'RESOURCE', severity: 'CRITICAL' },
                { id: 'n4', label: 'THREAD DEADLOCK', category: 'APPLICATION', severity: 'CRITICAL' },
                { id: 'n5', label: 'APPLICATION FAILURE', category: 'SYS.FAILURE', severity: 'CRITICAL' }
            ],
            links: [
                { source: 'n1', target: 'n3', label: 'Triggered Swapping' },
                { source: 'n2', target: 'n4', label: 'Blocking I/O' },
                { source: 'n3', target: 'n4', label: 'CPU Starvation' },
                { source: 'n4', target: 'n5', label: 'Process Termination' }
            ]
        };

        return {
            id: incId,
            timestamp: now / 1000,
            formatted_time: dateStr,
            title: `SIMULATED APPLICATION FAILURE (${incId} RECONSTRUCTION)`,
            severity: 'CRITICAL',
            category: 'SYS.FAILURE',
            summary: 'Simulated thread deadlock and resource saturation scenario (isolated from real telemetry).',
            is_simulated: true,
            origin: 'SIMULATED',
            verification_status: 'SIMULATED',
            metrics_snapshot: {
                cpu_peak: 98.4,
                memory_peak: 94.2,
                duration_seconds: 300,
                history: preMetrics
            },
            timeline: timelineEvents,
            relationship_map: relMap
        };
    },

    async generateReport(incidentId) {
        let rpt = null;
        try {
            const res = await fetch(`/api/report/${encodeURIComponent(incidentId)}`);
            if (!res.ok) throw new Error('API offline');
            rpt = await res.json();
        } catch (err) {
            const inc = this.localIncidents.find(i => i.id === incidentId);
            if (inc) {
                rpt = {
                    report_id: `RPT-${incidentId.replace('#', '')}-${Math.floor(Date.now() / 1000)}`,
                    generated_at: this.formatFullDate(Date.now()),
                    black_box_id: 'STATIC-DEMO-NODE',
                    incident_id: inc.id,
                    incident_title: inc.title,
                    origin: inc.origin || 'SIMULATED',
                    is_simulated: Boolean(inc.is_simulated),
                    verification_status: inc.verification_status || 'SIMULATED',
                    failure_time: inc.formatted_time,
                    system_status: 'SIMULATION AUDIT',
                    event_count: (inc.timeline || []).length,
                    telemetry_stats: { cpu_avg: 68.4, cpu_max: 99.8, mem_avg: 74.2, mem_max: 98.5, disk_max: 42.5, net_total_kb: 4820, samples_recorded: 61 },
                    reconstruction_timeline: inc.timeline || [],
                    relationship_map: inc.relationship_map || {},
                    disclaimer: 'SIMULATED INCIDENT REPORT — Generated for demonstration purposes only.'
                };
                this.localReports.unshift({
                    report_id: rpt.report_id,
                    incident_id: rpt.incident_id,
                    generated_at: rpt.generated_at,
                    is_simulated: rpt.is_simulated,
                    data: rpt
                });
            }
        }

        if (rpt) {
            const docBody = document.getElementById('report-document-body');
            if (!docBody) return;

            const isSim = Boolean(rpt.is_simulated);
            const classificationLabel = isSim
                ? 'SIMULATED'
                : `${this.escapeHtml(rpt.origin || 'REAL')} // ${CoreVisualizer.formatVerificationLabel(rpt.verification_status || 'SUSPECTED')}`;
            const stats = rpt.telemetry_stats || {
                cpu_avg: 0, cpu_max: 0, mem_avg: 0, mem_max: 0, disk_max: 0, net_total_kb: 0, samples_recorded: 0
            };

            let html = `
                <div class="report-header-banner">
                    <h1>DIGITAL BLACK BOX // FORENSIC INVESTIGATION REPORT</h1>
                    <div style="color:var(--text-secondary); font-size:0.8rem; margin-top:0.3rem;">
                        FLIGHT RECORDER &amp; SYSTEM FAILURE RECONSTRUCTION AUDIT
                    </div>
                </div>

                <table class="report-meta-table">
                    <tr>
                        <td><strong>REPORT ID:</strong> ${this.escapeHtml(rpt.report_id)}</td>
                        <td><strong>DEVICE / BLACK BOX ID:</strong> ${this.escapeHtml(rpt.black_box_id)}</td>
                    </tr>
                    <tr>
                        <td><strong>INCIDENT ID:</strong> ${this.escapeHtml(rpt.incident_id)}</td>
                        <td><strong>FAILURE TIMESTAMP:</strong> ${this.escapeHtml(rpt.failure_time)}</td>
                    </tr>
                    <tr>
                        <td><strong>CLASSIFICATION:</strong> ${classificationLabel}</td>
                        <td><strong>SYSTEM STATUS:</strong> ${this.escapeHtml(rpt.system_status)}</td>
                    </tr>
                    <tr>
                        <td colspan="2"><strong>INCIDENT TITLE:</strong> ${this.escapeHtml(rpt.incident_title)}</td>
                    </tr>
                </table>

                <div class="report-section-title">// TELEMETRY AUDIT SUMMARY</div>
                <div style="font-size:0.82rem; color:var(--text-primary); margin-bottom:1rem;">
                    Average CPU Load: <strong>${this.escapeHtml(stats.cpu_avg)}%</strong> (Peak: ${this.escapeHtml(stats.cpu_max)}%)<br>
                    Average Memory Usage: <strong>${this.escapeHtml(stats.mem_avg)}%</strong> (Peak: ${this.escapeHtml(stats.mem_max)}%)<br>
                    Peak Disk Utilization: <strong>${this.escapeHtml(stats.disk_max || 0)}%</strong><br>
                    Network Traffic Recorded: <strong>${this.escapeHtml(stats.net_total_kb)} KB</strong> across ${this.escapeHtml(stats.samples_recorded)} telemetry samples.
                </div>

                <div class="report-section-title">// 5-MINUTE RECONSTRUCTION TIMELINE</div>
                <table class="proc-table" style="margin-bottom:1.5rem;">
                    <thead>
                        <tr>
                            <th>TIME</th>
                            <th>OFFSET</th>
                            <th>CATEGORY</th>
                            <th>OBSERVED EVENT</th>
                        </tr>
                    </thead>
                    <tbody>
            `;

            (rpt.reconstruction_timeline || []).forEach(ev => {
                html += `
                    <tr>
                        <td>${this.escapeHtml(ev.timestamp)}</td>
                        <td>T${this.escapeHtml(ev.offset)}s</td>
                        <td>${this.escapeHtml(ev.category)}</td>
                        <td style="color:${ev.severity === 'CRITICAL' ? 'var(--accent-red)' : 'var(--text-primary)'}">${this.escapeHtml(ev.event)}</td>
                    </tr>
                `;
            });

            html += `
                    </tbody>
                </table>

                <div class="report-disclaimer-box">
                    "${this.escapeHtml(rpt.disclaimer)}"
                </div>
            `;

            docBody.innerHTML = html;
            document.getElementById('report-modal').style.display = 'flex';
            if (this.activeTab === 'reports') {
                this.fetchReportsArchive();
            }
        }
    }
};

document.addEventListener('DOMContentLoaded', () => {
    App.init();
});
