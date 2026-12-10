/* ==========================================================================
   DIGITAL BLACK BOX - INCIDENT RECONSTRUCTION & TIME MACHINE ENGINE
   ========================================================================== */

const ReconstructionEngine = {
    incidentData: null,
    telemetrySeries: [],
    timelineEvents: [],
    earliestOffset: -300,
    latestOffset: 0,
    isPlaying: false,
    playInterval: null,

    init() {
        this.emptyStateEl = document.getElementById('reconstruction-empty-state');
        this.containerEl = document.getElementById('reconstruction-container');
        this.reportBtn = document.getElementById('btn-generate-report');

        this.slider = document.getElementById('time-machine-slider');
        this.playBtn = document.getElementById('tm-play-btn');
        this.stepBackBtn = document.getElementById('tm-step-back');
        this.stepFwdBtn = document.getElementById('tm-step-fwd');

        this.scrubTimeEl = document.getElementById('tm-scrub-time');
        this.scrubOffsetEl = document.getElementById('tm-scrub-offset');
        this.scrubCpuEl = document.getElementById('tm-scrub-cpu');
        this.scrubRamEl = document.getElementById('tm-scrub-ram');
        this.procsBody = document.getElementById('tm-procs-body');
        this.timelineTree = document.getElementById('vertical-timeline-tree');

        if (this.slider) {
            this.slider.addEventListener('input', (e) => {
                this.scrubTo(parseInt(e.target.value, 10));
            });
        }

        if (this.playBtn) {
            this.playBtn.addEventListener('click', () => {
                this.togglePlay();
            });
        }

        if (this.stepBackBtn) {
            this.stepBackBtn.addEventListener('click', () => {
                const cur = parseInt(this.slider.value, 10);
                this.scrubTo(Math.max(0, cur - 5));
            });
        }

        if (this.stepFwdBtn) {
            this.stepFwdBtn.addEventListener('click', () => {
                const cur = parseInt(this.slider.value, 10);
                this.scrubTo(Math.min(300, cur + 5));
            });
        }

        this.showEmptyState();
    },

    showEmptyState() {
        if (this.isPlaying) {
            this.togglePlay();
        }
        this.incidentData = null;
        this.telemetrySeries = [];
        this.timelineEvents = [];
        if (this.emptyStateEl) this.emptyStateEl.style.display = 'block';
        if (this.containerEl) this.containerEl.style.display = 'none';
        if (this.reportBtn) this.reportBtn.disabled = true;
    },

    escapeHtml(str) {
        return String(str == null ? '' : str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    },

    loadIncident(data) {
        if (!data || !data.incident) {
            this.showEmptyState();
            return;
        }
        if (this.isPlaying) {
            this.togglePlay();
        }
        this.incidentData = data.incident;
        this.telemetrySeries = Array.isArray(data.telemetry_series) ? data.telemetry_series : [];
        this.timelineEvents = Array.isArray(data.timeline) ? data.timeline : [];

        if (this.telemetrySeries.length > 0) {
            const offsets = this.telemetrySeries.map(s => Number(s.offset_seconds || 0));
            this.earliestOffset = Math.min(...offsets);
            this.latestOffset = Math.max(...offsets);
        } else {
            this.earliestOffset = -300;
            this.latestOffset = 0;
        }

        // Switch from empty state to active reconstruction view
        if (this.emptyStateEl) this.emptyStateEl.style.display = 'none';
        if (this.containerEl) this.containerEl.style.display = 'flex';
        if (this.reportBtn) this.reportBtn.disabled = false;

        const isSim = Boolean(
            this.incidentData.is_simulated ||
            (this.incidentData.verification_status === 'SIMULATED') ||
            (this.incidentData.id && this.incidentData.id.toUpperCase().startsWith('SIM')) ||
            (this.incidentData.title && this.incidentData.title.toUpperCase().includes('SIMULATED'))
        );
        const verification = (this.incidentData.verification_status || (isSim ? 'SIMULATED' : 'SUSPECTED')).toUpperCase();
        const origin = this.incidentData.origin || (isSim ? 'SIMULATED' : 'REAL');

        // Header info (single simulation badge for simulated; verification badge for real)
        document.getElementById('recon-incident-id').innerText = this.incidentData.id;
        document.getElementById('recon-incident-title').innerText = this.incidentData.title;
        document.getElementById('recon-severity-tag').innerText = this.incidentData.severity;
        document.getElementById('recon-timestamp-str').innerText =
            `TIMESTAMP: ${this.incidentData.formatted_time} · ORIGIN: ${origin}` +
            (this.incidentData.device_id ? ` · DEVICE: ${this.incidentData.device_id}` : '');

        const verTag = document.getElementById('recon-verification-tag');
        const simTag = document.getElementById('recon-sim-tag');

        if (isSim) {
            if (verTag) verTag.style.display = 'none';
            if (simTag) simTag.style.display = 'inline-block';
        } else {
            if (simTag) simTag.style.display = 'none';
            if (verTag) {
                verTag.style.display = 'inline-block';
                verTag.innerText = typeof CoreVisualizer !== 'undefined'
                    ? CoreVisualizer.formatVerificationLabel(verification)
                    : verification;
                verTag.className = `verification-tag ${verification}`;
            }
        }

        // Render Step Timeline Tree
        this.renderTimelineTree();

        // Render Relationship Map
        if (typeof RelationshipMap !== 'undefined') {
            RelationshipMap.render(data.relationship_map);
        }

        // Reset Time Machine slider to 300 (failure/anomaly point T-0s)
        if (this.slider) {
            this.slider.value = 300;
            this.scrubTo(300);
        }
    },

    renderTimelineTree() {
        if (!this.timelineTree) return;
        if (!this.timelineEvents || this.timelineEvents.length === 0) {
            this.timelineTree.innerHTML = '<div class="empty-state-text">No timeline events recorded.</div>';
            return;
        }

        let html = '';
        this.timelineEvents.forEach((item, idx) => {
            html += `
                <div class="timeline-step-node ${this.escapeHtml(item.severity)}" id="timeline-node-${idx}">
                    <div class="node-indicator">●</div>
                    <div class="node-body">
                        <div class="node-time">${this.escapeHtml(item.timestamp)} (T${item.offset}s) [${this.escapeHtml(item.category)}]</div>
                        <div class="node-text">${this.escapeHtml(item.event)}</div>
                    </div>
                </div>
            `;
        });
        this.timelineTree.innerHTML = html;
    },

    scrubTo(val) {
        if (this.slider) this.slider.value = val;

        // val goes from 0 (T-300s) to 300 (T-0s)
        const targetOffset = -300 + val;

        // Check if targetOffset falls within recorded telemetry bounds (with 10s tolerance)
        const withinRecordedSpan = this.telemetrySeries.length > 0 &&
            targetOffset >= (this.earliestOffset - 10) &&
            targetOffset <= (this.latestOffset + 10);

        let closestSample = null;
        if (withinRecordedSpan) {
            let minDiff = Infinity;
            this.telemetrySeries.forEach(sample => {
                const diff = Math.abs(Number(sample.offset_seconds || 0) - targetOffset);
                if (diff < minDiff) {
                    minDiff = diff;
                    closestSample = sample;
                }
            });
        }

        if (closestSample) {
            if (this.scrubTimeEl) this.scrubTimeEl.innerText = closestSample.formatted_time;
            if (this.scrubOffsetEl) this.scrubOffsetEl.innerText = `${targetOffset >= 0 ? '+' : ''}${targetOffset}s`;
            if (this.scrubCpuEl) this.scrubCpuEl.innerText = `${closestSample.cpu_percent}%`;
            if (this.scrubRamEl) this.scrubRamEl.innerText = `${closestSample.memory_percent}%`;
            this.renderProcesses(closestSample.processes || []);
        } else {
            if (this.scrubTimeEl) this.scrubTimeEl.innerText = 'NO SAMPLE';
            if (this.scrubOffsetEl) this.scrubOffsetEl.innerText = `${targetOffset >= 0 ? '+' : ''}${targetOffset}s`;
            if (this.scrubCpuEl) this.scrubCpuEl.innerText = '--';
            if (this.scrubRamEl) this.scrubRamEl.innerText = '--';
            if (this.procsBody) {
                const msg = this.telemetrySeries.length > 0
                    ? `No telemetry recorded at T${targetOffset}s (recorded range: T${this.earliestOffset}s to T${this.latestOffset}s).`
                    : 'No telemetry samples recorded for this incident.';
                this.procsBody.innerHTML = `<tr><td colspan="4" class="empty-state-text">${this.escapeHtml(msg)}</td></tr>`;
            }
        }

        // Highlight timeline node corresponding to closest offset
        this.highlightTimelineNode(targetOffset);
    },

    renderProcesses(procs) {
        if (!this.procsBody) return;
        if (!procs || procs.length === 0) {
            this.procsBody.innerHTML = '<tr><td colspan="4" class="empty-state-text">No process data captured at this sample.</td></tr>';
            return;
        }

        let html = '';
        procs.forEach(p => {
            html += `
                <tr>
                    <td>${this.escapeHtml(p.pid)}</td>
                    <td style="color:${p.cpu > 50 ? 'var(--accent-red)' : 'var(--text-primary)'}">${this.escapeHtml(p.name)}</td>
                    <td style="color:var(--accent-cyan)">${this.escapeHtml(p.cpu)}%</td>
                    <td>${this.escapeHtml(p.mem)}%</td>
                </tr>
            `;
        });
        this.procsBody.innerHTML = html;
    },

    highlightTimelineNode(targetOffset) {
        this.timelineEvents.forEach((ev, idx) => {
            const el = document.getElementById(`timeline-node-${idx}`);
            if (el) {
                if (Math.abs(ev.offset - targetOffset) <= 15) {
                    el.classList.add('active');
                } else {
                    el.classList.remove('active');
                }
            }
        });
    },

    togglePlay() {
        if (!this.incidentData) return;

        if (this.isPlaying) {
            clearInterval(this.playInterval);
            this.playInterval = null;
            this.isPlaying = false;
            if (this.playBtn) this.playBtn.innerText = '▶ PLAY';
        } else {
            this.isPlaying = true;
            if (this.playBtn) this.playBtn.innerText = '⏸ PAUSE';

            if (parseInt(this.slider.value, 10) >= 300) {
                // Start playback at the beginning of actual recorded telemetry
                const startVal = this.telemetrySeries.length > 0
                    ? Math.max(0, Math.min(298, 300 + this.earliestOffset))
                    : 0;
                this.slider.value = startVal;
                this.scrubTo(startVal);
            }

            this.playInterval = setInterval(() => {
                let cur = parseInt(this.slider.value, 10) + 2;
                if (cur >= 300) {
                    cur = 300;
                    this.scrubTo(cur);
                    this.togglePlay();
                    return;
                }
                this.scrubTo(cur);
            }, 200);
        }
    }
};
