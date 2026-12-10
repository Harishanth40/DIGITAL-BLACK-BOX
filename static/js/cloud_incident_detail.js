/* ==========================================================================
   DIGITAL BLACK BOX — PHASE 4 CLOUD INCIDENT INVESTIGATION & TIME MACHINE
   Interactive 5-minute historical playback, gap-honest telemetry charts,
   deterministic evidence analysis, and interactive SVG event relationship map.
   ========================================================================== */

const CloudIncidentDetail = {
    incidentId: '',
    payload: null,
    recon: null,
    windowSeconds: 300,
    timelineStartOffset: -300,
    currentOffset: 0,
    isPlaying: false,
    speed: 1,
    playTimer: null,
    mapZoom: 1,
    mapFilter: 'ALL',
    selectedNodeId: null,

    init() {
        const root = document.getElementById('inv-root');
        this.incidentId = root ? (root.dataset.incidentId || '').trim() : '';

        // Auto-pause CloudCore background refresh while investigating a historical snapshot
        // so playback state is never interrupted by 60s polls.
        if (typeof CloudCore !== 'undefined') {
            CloudCore.autoPaused = true;
            CloudCore.updateRefreshPill();
            CloudCore.registerRefresh(() => this.load());
        }

        this.bindControls();
        this.load();
    },

    bindControls() {
        const slider = document.getElementById('inv-tm-slider');
        if (slider) {
            slider.addEventListener('input', (e) => {
                this.scrubTo(parseInt(e.target.value, 10));
            });
        }

        document.getElementById('tm-btn-play')?.addEventListener('click', () => this.togglePlay());
        document.getElementById('tm-btn-start')?.addEventListener('click', () => {
            this.pause();
            const earliest = this.recon?.coverage?.earliest_offset;
            this.scrubTo(earliest != null ? Math.max(this.timelineStartOffset, earliest) : this.timelineStartOffset);
        });
        document.getElementById('tm-btn-end')?.addEventListener('click', () => {
            this.pause();
            this.scrubTo(0);
        });
        document.getElementById('tm-btn-back-10')?.addEventListener('click', () => {
            this.pause();
            this.scrubTo(Math.max(this.timelineStartOffset, this.currentOffset - 10));
        });
        document.getElementById('tm-btn-back-1')?.addEventListener('click', () => {
            this.pause();
            this.scrubTo(Math.max(this.timelineStartOffset, this.currentOffset - 1));
        });
        document.getElementById('tm-btn-fwd-1')?.addEventListener('click', () => {
            this.pause();
            this.scrubTo(Math.min(0, this.currentOffset + 1));
        });
        document.getElementById('tm-btn-fwd-10')?.addEventListener('click', () => {
            this.pause();
            this.scrubTo(Math.min(0, this.currentOffset + 10));
        });

        // Playback speed pills
        document.querySelectorAll('#tm-speed-buttons .range-btn').forEach(btn => {
            btn.addEventListener('click', () => {
                document.querySelectorAll('#tm-speed-buttons .range-btn').forEach(b => b.classList.remove('active'));
                btn.classList.add('active');
                this.speed = Math.max(0.5, Math.min(10, parseFloat(btn.dataset.speed || '1') || 1));
                if (this.isPlaying) {
                    this._startPlayLoop();
                }
            });
        });

        // Interactive relationship map zoom & category filters
        document.getElementById('map-zoom-in')?.addEventListener('click', () => {
            this.mapZoom = Math.min(1.6, Number((this.mapZoom + 0.15).toFixed(2)));
            this.updateMapZoom();
        });
        document.getElementById('map-zoom-out')?.addEventListener('click', () => {
            this.mapZoom = Math.max(0.7, Number((this.mapZoom - 0.15).toFixed(2)));
            this.updateMapZoom();
        });
        document.getElementById('map-zoom-reset')?.addEventListener('click', () => {
            this.mapZoom = 1;
            this.updateMapZoom();
        });
        document.querySelectorAll('#inv-map-filters .range-btn').forEach(btn => {
            btn.addEventListener('click', () => {
                document.querySelectorAll('#inv-map-filters .range-btn').forEach(b => b.classList.remove('active'));
                btn.classList.add('active');
                this.mapFilter = btn.dataset.cat || 'ALL';
                this.renderRelationshipMap();
            });
        });

        // Event delegation for jump-to-offset buttons in analysis, timeline, coverage track, & node inspector
        document.getElementById('inv-root')?.addEventListener('click', (e) => {
            const jumpTarget = e.target.closest('[data-jump-offset]');
            if (jumpTarget) {
                const raw = parseInt(jumpTarget.dataset.jumpOffset, 10);
                if (!Number.isNaN(raw)) {
                    this.pause();
                    this.scrubTo(Math.max(this.timelineStartOffset, Math.min(0, raw)));
                }
                return;
            }
            const nodeGroup = e.target.closest('[data-map-node-id]');
            if (nodeGroup) {
                this.selectMapNode(nodeGroup.dataset.mapNodeId);
            }
        });

        // Click-to-scrub on historical telemetry charts
        ['inv-chart-cpu', 'inv-chart-mem', 'inv-chart-disk', 'inv-chart-net'].forEach(canvasId => {
            const canvas = document.getElementById(canvasId);
            if (!canvas) return;
            canvas.style.cursor = 'crosshair';
            canvas.addEventListener('click', (e) => {
                if (!this.recon) return;
                const rect = canvas.getBoundingClientRect();
                const padL = 42;
                const padR = 14;
                const plotW = Math.max(10, rect.width - padL - padR);
                const frac = Math.max(0, Math.min(1, (e.clientX - rect.left - padL) / plotW));
                const off = Math.round(this.timelineStartOffset + frac * Math.abs(this.timelineStartOffset));
                this.pause();
                this.scrubTo(off);
            });
        });

        // Keyboard playback shortcuts (Space / ArrowLeft / ArrowRight)
        document.addEventListener('keydown', (e) => {
            if (!this.recon) return;
            const tag = (e.target && e.target.tagName) ? e.target.tagName.toUpperCase() : '';
            if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
            if (e.code === 'Space') {
                e.preventDefault();
                this.togglePlay();
            } else if (e.code === 'ArrowLeft') {
                e.preventDefault();
                this.pause();
                this.scrubTo(Math.max(this.timelineStartOffset, this.currentOffset - (e.shiftKey ? 10 : 1)));
            } else if (e.code === 'ArrowRight') {
                e.preventDefault();
                this.pause();
                this.scrubTo(Math.min(0, this.currentOffset + (e.shiftKey ? 10 : 1)));
            }
        });

        window.addEventListener('resize', () => {
            if (this.recon) this.renderHistoricalCharts();
        });
    },

    async load() {
        const loadingEl = document.getElementById('inv-loading-state');
        const errEl = document.getElementById('inv-error-state');
        const nfEl = document.getElementById('inv-not-found-state');
        const wsEl = document.getElementById('inv-workspace');

        if (loadingEl) loadingEl.style.display = 'block';
        if (errEl) errEl.style.display = 'none';
        if (nfEl) nfEl.style.display = 'none';
        if (wsEl) wsEl.style.display = 'none';

        if (!this.incidentId) {
            if (loadingEl) loadingEl.style.display = 'none';
            if (nfEl) nfEl.style.display = 'block';
            return;
        }

        try {
            const data = await CloudCore.apiFetch(`/api/cloud/incidents/${encodeURIComponent(this.incidentId)}`);
            this.payload = data;
            this.recon = data.reconstruction || null;
            if (!this.recon || !this.recon.incident) {
                throw new Error('Malformed incident reconstruction response.');
            }

            this.windowSeconds = Math.max(30, Number(this.recon.window?.window_seconds || 300));
            this.timelineStartOffset = Math.min(
                -30,
                Number(this.recon.window?.timeline_start_offset ?? -this.windowSeconds)
            );
            const slider = document.getElementById('inv-tm-slider');
            if (slider) {
                slider.min = String(this.timelineStartOffset);
                slider.max = '0';
                slider.value = '0';
            }

            // Enable export links and device link
            const jsonBtn = document.getElementById('inv-export-json');
            const pdfBtn = document.getElementById('inv-export-pdf');
            const devLink = document.getElementById('inv-device-link');
            const reportUrls = data.report_urls || {};
            if (jsonBtn && reportUrls.json) {
                jsonBtn.href = reportUrls.json;
                jsonBtn.classList.remove('disabled-link');
                jsonBtn.removeAttribute('aria-disabled');
            }
            if (pdfBtn && reportUrls.pdf) {
                pdfBtn.href = reportUrls.pdf;
                pdfBtn.classList.remove('disabled-link');
                pdfBtn.removeAttribute('aria-disabled');
            }
            if (devLink && this.recon.device?.id) {
                devLink.href = `/cloud/devices/${encodeURIComponent(this.recon.device.id)}`;
                devLink.style.display = 'inline-flex';
            }

            if (loadingEl) loadingEl.style.display = 'none';
            if (wsEl) wsEl.style.display = 'flex';

            this.renderHeader();
            this.renderMissingBanner();
            this.renderCoverageTrack();
            this.renderAnalysis();
            this.renderTimeline();
            this.renderTopProcessesFooter();
            this.renderRelationshipMap();
            this.renderLimitations();

            // Always start Time Machine at T-0s (detection anchor) so any pre-detection
            // blackout immediately displays NO DATA honestly, with a one-click jump to last sample.
            this.scrubTo(0);

            if (!data.reconstruction_engine_version || !this.recon.timestamps) {
                const errBanner = document.getElementById('inv-error-state');
                if (errBanner) {
                    errBanner.style.display = 'block';
                    errBanner.innerText = 'STALE BACKEND PROCESS DETECTED: Restart `python app.py` so the updated Phase 4.2 timestamp alignment engine is loaded.';
                }
            }
        } catch (err) {
            if (loadingEl) loadingEl.style.display = 'none';
            const msg = String(err.message || '');
            if (msg.toLowerCase().includes('not found') || msg.includes('404')) {
                if (nfEl) nfEl.style.display = 'block';
            } else if (errEl) {
                errEl.style.display = 'block';
                errEl.innerText = `Unable to load cloud incident investigation: ${msg}`;
            }
        }
    },

    renderHeader() {
        const inc = this.recon.incident;
        const dev = this.recon.device;
        const cov = this.recon.coverage;
        const ts = this.recon.timestamps || {};
        const ver = (inc.verification_status || 'SUSPECTED').toUpperCase();
        const recStatus = (cov.recording_status || 'UNAVAILABLE').toUpperCase();
        const detCovPct = cov.detection_window_coverage_percent ?? cov.coverage_percent ?? 0;
        const cfgWin = cov.configured_window_seconds || 300;
        const missingTail = Number(ts.missing_tail_seconds || 0);

        const badgesEl = document.getElementById('inv-header-badges');
        if (badgesEl) {
            badgesEl.innerHTML = `
                <span class="inc-id-badge">${CloudCore.esc(inc.local_incident_id || inc.id)}</span>
                <span class="status-pill ${CloudCore.esc(inc.severity)}">${CloudCore.esc(inc.severity)}</span>
                <span class="verification-tag ${CloudCore.esc(ver)}">${CloudCore.esc(CloudCore.verificationLabel(ver))}</span>
                <span class="coverage-pill ${CloudCore.esc(recStatus)}">DETECTION ${CloudCore.esc(cfgWin)}s WINDOW: ${CloudCore.esc(recStatus)} (${CloudCore.esc(detCovPct)}%)</span>
            `;
        }

        const titleEl = document.getElementById('inv-title');
        const sumEl = document.getElementById('inv-summary');
        if (titleEl) titleEl.innerText = inc.title || 'Cloud Incident';
        if (sumEl) sumEl.innerText = inc.summary || 'No summary provided.';

        const metaEl = document.getElementById('inv-meta-strip');
        if (metaEl) {
            const devUrl = `/cloud/devices/${encodeURIComponent(dev.id || '')}`;
            const platform = `${dev.os_family || 'unknown'} ${dev.os_release || ''} (${dev.architecture || 'unknown'}${dev.cpu_count ? `, ${dev.cpu_count} vCPU` : ''})`;
            const hbLocal = ts.last_recorded_heartbeat_utc
                ? CloudCore.formatLocalDateTime(ts.last_recorded_heartbeat_utc)
                : 'No samples recorded';
            const hbSub = missingTail > 0
                ? `UTC: ${ts.last_recorded_heartbeat_utc || '--'} · GAP: ${missingTail}s before detection`
                : `UTC: ${ts.last_recorded_heartbeat_utc || '--'} · Continuous up to trigger`;
            metaEl.innerHTML = `
                <div class="inv-meta-cell">
                    <span class="lbl">HOST DEVICE</span>
                    <span class="val"><a class="device-name-link" href="${devUrl}">${CloudCore.esc(dev.label || 'Unknown Device')}</a></span>
                    <span class="mono-sub">${CloudCore.esc(dev.agent_device_id || dev.id || '--')}</span>
                </div>
                <div class="inv-meta-cell">
                    <span class="lbl">DETECTION TIME (T-0s)</span>
                    <span class="val">${CloudCore.esc(CloudCore.formatLocalDateTime(ts.detection_time_utc || inc.occurred_at))}</span>
                    <span class="mono-sub">UTC: ${CloudCore.esc(ts.detection_time_utc || inc.occurred_at || '--')}</span>
                </div>
                <div class="inv-meta-cell">
                    <span class="lbl">LAST RECORDED HEARTBEAT</span>
                    <span class="val">${CloudCore.esc(hbLocal)}</span>
                    <span class="mono-sub">${CloudCore.esc(hbSub)}</span>
                </div>
                <div class="inv-meta-cell">
                    <span class="lbl">CLASSIFICATION &amp; PLATFORM</span>
                    <span class="val">${CloudCore.esc(inc.classification || ver)}</span>
                    <span class="mono-sub">${CloudCore.esc(platform)} · HASH: ${CloudCore.esc(dev.hostname_hash || '--')}</span>
                </div>
            `;
        }

        const covSum = document.getElementById('inv-coverage-summary');
        if (covSum) {
            const cadenceText = cov.cadence_seconds ? `~${cov.cadence_seconds}s cadence` : 'no cadence';
            const tlSpan = cov.timeline_span_seconds || Math.abs(this.timelineStartOffset);
            const tlCov = cov.timeline_coverage_percent ?? detCovPct;
            covSum.innerText = `${cov.recorded_samples} real sample(s) · ${detCovPct}% of ${cfgWin}s detection window (${tlCov}% of ${tlSpan}s timeline; ${cadenceText})`;
        }

        const axisEl = document.getElementById('tm-axis-labels');
        if (axisEl) {
            const w = Math.abs(this.timelineStartOffset);
            axisEl.innerHTML = `
                <span>T-${w}s</span>
                <span>T-${Math.round(w * 0.75)}s</span>
                <span>T-${Math.round(w * 0.5)}s</span>
                <span>T-${Math.round(w * 0.25)}s</span>
                <span>T-0s (DETECTION)</span>
            `;
        }
    },

    renderMissingBanner() {
        const el = document.getElementById('inv-missing-banner');
        if (!el) return;
        const cov = this.recon.coverage;
        const detCovPct = cov.detection_window_coverage_percent ?? cov.coverage_percent ?? 0;
        const cfgWin = cov.configured_window_seconds || 300;
        if (cov.is_complete) {
            el.style.display = 'none';
            return;
        }
        el.style.display = 'block';
        const gaps = Array.isArray(cov.missing_intervals) ? cov.missing_intervals : [];
        const itemsHtml = gaps.slice(0, 6).map(g => `
            <li>
                <strong>T${CloudCore.esc(g.start_offset)}s → T${CloudCore.esc(g.end_offset)}s (${CloudCore.esc(g.duration_seconds)}s):</strong>
                ${CloudCore.esc(g.reason)}
            </li>
        `).join('');
        const latestOff = cov.latest_offset;
        const jumpHtml = (latestOff != null && latestOff < 0)
            ? `<div style="margin-top:0.55rem;"><button type="button" class="console-btn" data-jump-offset="${CloudCore.esc(latestOff)}">JUMP TO LAST RECORDED SAMPLE (T${CloudCore.esc(latestOff)}s) ↗</button></div>`
            : '';
        el.innerHTML = `
            <div style="font-weight:700; margin-bottom:0.35rem;">
                INCOMPLETE RECORDING WINDOW (${CloudCore.esc(cov.recording_status)} — ${CloudCore.esc(detCovPct)}% OF ${CloudCore.esc(cfgWin)}s DETECTION WINDOW COVERED · ${CloudCore.esc(cov.missing_seconds)}s UNRECORDED)
            </div>
            <div style="font-size:0.78rem; margin-bottom:0.4rem;">
                Missing samples and interruption blackouts are explicitly highlighted in crimson below and are never fabricated or interpolated.
            </div>
            ${itemsHtml ? `<ul class="inv-gap-list">${itemsHtml}</ul>` : ''}
            ${jumpHtml}
        `;
    },

    renderCoverageTrack() {
        const track = document.getElementById('tm-coverage-track');
        if (!track) return;
        const cov = this.recon.coverage;
        const series = this.recon.telemetry_series || [];
        const events = this.recon.timeline || [];
        const startOff = this.timelineStartOffset;
        const span = Math.max(1, Math.abs(startOff));

        const pct = (off) => {
            const clamped = Math.max(startOff, Math.min(0, Number(off || 0)));
            return (((clamped - startOff) / span) * 100).toFixed(3);
        };

        let html = '';

        // Missing windows in hatched crimson
        (cov.missing_intervals || []).forEach(g => {
            const left = Number(pct(g.start_offset));
            const right = Number(pct(g.end_offset));
            const width = Math.max(0.5, right - left);
            html += `<div class="tm-track-missing" style="left:${left}%; width:${width}%;" title="${CloudCore.esc(g.reason)}"></div>`;
        });

        // Recorded sample markers (cyan ticks)
        series.forEach(s => {
            const left = pct(s.offset_seconds);
            html += `<div class="tm-track-sample" style="left:${left}%;"></div>`;
        });

        // Clickable event ticks on track
        events.forEach(ev => {
            const left = pct(ev.offset_seconds);
            const sev = (ev.severity || 'INFO').toUpperCase();
            html += `<button type="button" class="tm-track-event ${CloudCore.esc(sev)}" style="left:${left}%;" data-jump-offset="${CloudCore.esc(ev.offset_seconds)}" title="T${CloudCore.esc(ev.offset_seconds)}s [${CloudCore.esc(sev)}]: ${CloudCore.esc(ev.message)}"></button>`;
        });

        track.innerHTML = html;
    },

    findSampleAtOffset(targetOffset) {
        const series = this.recon?.telemetry_series || [];
        if (series.length === 0) return { sample: null, missingReason: 'No telemetry samples recorded in this snapshot.' };

        const cov = this.recon.coverage;
        // Check if targetOffset falls strictly inside a known missing interval
        const gaps = cov.missing_intervals || [];
        for (let i = 0; i < gaps.length; i++) {
            const g = gaps[i];
            if (targetOffset > g.start_offset && targetOffset < g.end_offset) {
                return { sample: null, missingReason: g.reason };
            }
            if (g.kind === 'LEADING_UNRECORDED' && targetOffset < g.end_offset) {
                return { sample: null, missingReason: g.reason };
            }
            if ((g.kind === 'TRAILING_UNRECORDED' || g.kind === 'INTERRUPTION_GAP') && targetOffset > g.start_offset) {
                return { sample: null, missingReason: g.reason };
            }
        }

        const tolerance = Math.max(2, Math.min(6, Math.round(cov.cadence_seconds || 2)));
        let best = null;
        let minDiff = Infinity;
        for (let i = 0; i < series.length; i++) {
            const diff = Math.abs(Number(series[i].offset_seconds) - targetOffset);
            if (diff < minDiff) {
                minDiff = diff;
                best = series[i];
            }
        }
        if (best && minDiff <= tolerance) {
            return { sample: best, missingReason: null };
        }
        return {
            sample: null,
            missingReason: `No recorded sample within ±${tolerance}s of T${targetOffset}s (nearest recorded offset: T${best ? best.offset_seconds : '--'}s).`
        };
    },

    scrubTo(offsetVal) {
        if (!this.recon) return;
        const off = Math.max(this.timelineStartOffset, Math.min(0, Math.round(Number(offsetVal) || 0)));
        this.currentOffset = off;

        const slider = document.getElementById('inv-tm-slider');
        if (slider) slider.value = String(off);

        const offsetLabel = off === 0 ? 'T-0s' : `T${off}s`;
        const hudOff = document.getElementById('hud-offset');
        const procLbl = document.getElementById('inv-proc-offset-lbl');
        if (hudOff) hudOff.innerText = offsetLabel;
        if (procLbl) procLbl.innerText = offsetLabel;

        const { sample, missingReason } = this.findSampleAtOffset(off);
        const statusEl = document.getElementById('hud-sample-status');
        const clockEl = document.getElementById('hud-clock');
        const cpuEl = document.getElementById('hud-cpu');
        const memEl = document.getElementById('hud-mem');
        const diskEl = document.getElementById('hud-disk');
        const netEl = document.getElementById('hud-net');

        if (sample) {
            if (statusEl) {
                statusEl.innerHTML = '<span class="status-pill ACTIVE">RECORDED</span>';
            }
            if (clockEl) {
                if (sample.timestamp_iso) {
                    const localT = CloudCore.formatLocalDateTime(sample.timestamp_iso);
                    const utcT = CloudCore.formatUtcTime(sample.timestamp_iso);
                    clockEl.innerText = `${localT} (${utcT} UTC)`;
                } else {
                    clockEl.innerText = '--';
                }
            }
            if (cpuEl) cpuEl.innerText = sample.cpu_percent != null ? `${sample.cpu_percent}%` : 'N/A';
            if (memEl) memEl.innerText = sample.memory_percent != null ? `${sample.memory_percent}%` : 'N/A';
            if (diskEl) diskEl.innerText = sample.disk_percent != null ? `${sample.disk_percent}%` : 'N/A';
            if (netEl) {
                if (sample.net_sent_kbps != null || sample.net_recv_kbps != null) {
                    const tx = sample.net_sent_kbps != null ? `${sample.net_sent_kbps}` : '--';
                    const rx = sample.net_recv_kbps != null ? `${sample.net_recv_kbps}` : '--';
                    netEl.innerText = `↑${tx} / ↓${rx} KB/s`;
                } else if (sample.net_sent != null || sample.net_recv != null) {
                    netEl.innerText = `TX ${CloudCore.formatBytes(sample.net_sent)} · RX ${CloudCore.formatBytes(sample.net_recv)}`;
                } else {
                    netEl.innerText = 'N/A';
                }
            }
            this.renderProcessTable(sample.processes || [], null);
        } else {
            if (statusEl) {
                statusEl.innerHTML = '<span class="status-pill CRITICAL">NO DATA</span>';
            }
            if (clockEl) {
                const anchorIso = this.recon.timestamps?.detection_time_utc || this.recon.window?.anchor_iso || this.recon.incident?.occurred_at;
                const anchorMs = anchorIso ? Date.parse(anchorIso) : NaN;
                if (!Number.isNaN(anchorMs)) {
                    const offIso = new Date(anchorMs + off * 1000).toISOString();
                    clockEl.innerText = `${CloudCore.formatLocalDateTime(offIso)} (${CloudCore.formatUtcTime(offIso)} UTC)`;
                } else {
                    clockEl.innerText = 'NO DATA';
                }
            }
            if (cpuEl) cpuEl.innerText = 'NO DATA';
            if (memEl) memEl.innerText = 'NO DATA';
            if (diskEl) diskEl.innerText = 'NO DATA';
            if (netEl) netEl.innerText = 'NO DATA';
            this.renderProcessTable([], missingReason || `NO DATA — no sample recorded at ${offsetLabel}.`);
        }

        this.highlightTimelineAt(off);
        this.renderHistoricalCharts();
    },

    togglePlay() {
        if (!this.recon) return;
        if (this.isPlaying) {
            this.pause();
        } else {
            this.play();
        }
    },

    play() {
        if (!this.recon) return;
        if (this.currentOffset >= 0) {
            const earliest = this.recon.coverage?.earliest_offset;
            const startOff = (earliest != null && earliest < 0)
                ? Math.max(this.timelineStartOffset, earliest)
                : this.timelineStartOffset;
            this.scrubTo(startOff);
        }
        this.isPlaying = true;
        const btn = document.getElementById('tm-btn-play');
        if (btn) btn.innerText = '⏸ PAUSE';
        this._startPlayLoop();
    },

    _startPlayLoop() {
        if (this.playTimer) {
            clearInterval(this.playTimer);
            this.playTimer = null;
        }
        const stepMs = Math.max(80, Math.round(1000 / this.speed));
        this.playTimer = setInterval(() => {
            if (this.currentOffset >= 0) {
                this.pause();
                return;
            }
            this.scrubTo(this.currentOffset + 1);
        }, stepMs);
    },

    pause() {
        this.isPlaying = false;
        if (this.playTimer) {
            clearInterval(this.playTimer);
            this.playTimer = null;
        }
        const btn = document.getElementById('tm-btn-play');
        if (btn) btn.innerText = '▶ PLAY';
    },

    renderHistoricalCharts() {
        const series = this.recon.telemetry_series || [];
        const cov = this.recon.coverage;
        const res = this.recon.analysis?.resource_summary || {};

        const statCpu = document.getElementById('inv-stat-cpu');
        const statMem = document.getElementById('inv-stat-mem');
        const statDisk = document.getElementById('inv-stat-disk');
        const statNet = document.getElementById('inv-stat-net');

        if (statCpu) statCpu.innerText = res.cpu?.available ? `AVG ${res.cpu.avg}% · PEAK ${res.cpu.peak}%` : 'UNAVAILABLE';
        if (statMem) statMem.innerText = res.memory?.available ? `AVG ${res.memory.avg}% · PEAK ${res.memory.peak}%` : 'UNAVAILABLE';
        if (statDisk) statDisk.innerText = res.disk?.available ? `AVG ${res.disk.avg}% · PEAK ${res.disk.peak}%` : 'UNAVAILABLE';
        if (statNet) {
            statNet.innerText = res.network?.available
                ? `TX ${CloudCore.formatBytes(res.network.total_sent_bytes)} · RX ${CloudCore.formatBytes(res.network.total_recv_bytes)}`
                : 'UNAVAILABLE';
        }

        this._drawWindowChart('inv-chart-cpu', series, cov, [
            { key: 'cpu_percent', color: '#00d2ff', fill: 'rgba(0, 210, 255, 0.14)' }
        ], { fixedMax: 100, unit: '%' });

        this._drawWindowChart('inv-chart-mem', series, cov, [
            { key: 'memory_percent', color: '#10b981', fill: 'rgba(16, 185, 129, 0.14)' }
        ], { fixedMax: 100, unit: '%' });

        this._drawWindowChart('inv-chart-disk', series, cov, [
            { key: 'disk_percent', color: '#38bdf8', fill: 'rgba(56, 189, 248, 0.12)' }
        ], { fixedMax: 100, unit: '%' });

        this._drawWindowChart('inv-chart-net', series, cov, [
            { key: 'net_recv_kbps', color: '#00d2ff', fill: 'rgba(0, 210, 255, 0.10)' },
            { key: 'net_sent_kbps', color: '#f59e0b', fill: null, dashed: true }
        ], { fixedMax: null, unit: ' KB/s' });
    },

    _drawWindowChart(canvasId, series, coverage, lines, opts) {
        const canvas = document.getElementById(canvasId);
        if (!canvas) return;

        const dpr = window.devicePixelRatio || 1;
        const cssW = Math.max(240, canvas.clientWidth || 500);
        const cssH = Math.max(150, canvas.clientHeight || 190);
        if (canvas.width !== Math.round(cssW * dpr) || canvas.height !== Math.round(cssH * dpr)) {
            canvas.width = Math.round(cssW * dpr);
            canvas.height = Math.round(cssH * dpr);
        }

        const ctx = canvas.getContext('2d');
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

        ctx.fillStyle = '#080b0f';
        ctx.fillRect(0, 0, cssW, cssH);

        const padL = 42;
        const padR = 14;
        const padT = 14;
        const padB = 24;
        const plotW = Math.max(10, cssW - padL - padR);
        const plotH = Math.max(10, cssH - padT - padB);
        const startOff = this.timelineStartOffset;
        const span = Math.max(1, Math.abs(startOff));

        const xFor = (off) => {
            const clamped = Math.max(startOff, Math.min(0, Number(off || 0)));
            return padL + ((clamped - startOff) / span) * plotW;
        };

        // 1. Shaded missing recording intervals (crimson band)
        (coverage.missing_intervals || []).forEach(g => {
            const gx1 = xFor(g.start_offset);
            const gx2 = xFor(g.end_offset);
            if (gx2 > gx1) {
                ctx.fillStyle = 'rgba(239, 68, 68, 0.14)';
                ctx.fillRect(gx1, padT, gx2 - gx1, plotH);
                if (gx2 - gx1 >= 52) {
                    ctx.fillStyle = 'rgba(254, 202, 202, 0.55)';
                    ctx.font = '9px JetBrains Mono, monospace';
                    ctx.textAlign = 'center';
                    ctx.fillText('MISSING', (gx1 + gx2) / 2, padT + 14);
                }
            }
        });

        // 2. Y scale & grid
        let maxY = opts.fixedMax;
        if (!maxY) {
            let peak = 1;
            series.forEach(s => {
                lines.forEach(l => {
                    if (s[l.key] != null) peak = Math.max(peak, Number(s[l.key]));
                });
            });
            maxY = Math.ceil(peak * 1.15);
        }

        ctx.font = '10px JetBrains Mono, monospace';
        ctx.textAlign = 'right';
        for (let step = 0; step <= 4; step++) {
            const frac = step / 4;
            const y = padT + plotH - frac * plotH;
            ctx.strokeStyle = 'rgba(255,255,255,0.06)';
            ctx.lineWidth = 1;
            ctx.beginPath();
            ctx.moveTo(padL, y);
            ctx.lineTo(padL + plotW, y);
            ctx.stroke();

            ctx.fillStyle = '#6e7681';
            const lbl = opts.unit === '%' ? `${Math.round(frac * maxY)}%` : `${Math.round(frac * maxY)}`;
            ctx.fillText(lbl, padL - 6, y + 3);
        }

        const yFor = (val) => {
            const clamped = Math.max(0, Math.min(maxY, Number(val || 0)));
            return padT + plotH - (clamped / maxY) * plotH;
        };

        // 3. Plot actual recorded samples (strictly break line on >10s gaps)
        const hasAnyData = lines.some(l => series.some(s => s[l.key] != null));
        if (!hasAnyData) {
            ctx.fillStyle = '#8b949e';
            ctx.font = '11px JetBrains Mono, monospace';
            ctx.textAlign = 'center';
            ctx.fillText('NO RECORDED SAMPLES FOR THIS METRIC', padL + plotW / 2, padT + plotH / 2 + 4);
        } else {
            lines.forEach(line => {
                const pts = series
                    .filter(s => s[line.key] != null)
                    .map(s => ({ off: Number(s.offset_seconds), ts: Number(s.timestamp || 0), val: Number(s[line.key]) }));
                if (pts.length === 0) return;

                ctx.save();
                ctx.strokeStyle = line.color;
                ctx.lineWidth = line.dashed ? 1.5 : 2;
                if (line.dashed) ctx.setLineDash([4, 3]);

                let segStart = 0;
                const drawSeg = (a, b) => {
                    ctx.beginPath();
                    for (let i = a; i <= b; i++) {
                        const px = xFor(pts[i].off);
                        const py = yFor(pts[i].val);
                        if (i === a) ctx.moveTo(px, py);
                        else ctx.lineTo(px, py);
                    }
                    ctx.stroke();

                    if (line.fill && b > a) {
                        ctx.lineTo(xFor(pts[b].off), padT + plotH);
                        ctx.lineTo(xFor(pts[a].off), padT + plotH);
                        ctx.closePath();
                        ctx.fillStyle = line.fill;
                        ctx.fill();
                    }
                    if (a === b) {
                        ctx.fillStyle = line.color;
                        ctx.beginPath();
                        ctx.arc(xFor(pts[a].off), yFor(pts[a].val), 3, 0, Math.PI * 2);
                        ctx.fill();
                    }
                };

                for (let i = 1; i < pts.length; i++) {
                    const gap = (pts[i].ts && pts[i - 1].ts)
                        ? (pts[i].ts - pts[i - 1].ts)
                        : (pts[i].off - pts[i - 1].off);
                    if (gap > 10) {
                        drawSeg(segStart, i - 1);
                        segStart = i;
                    }
                }
                drawSeg(segStart, pts.length - 1);
                ctx.restore();
            });
        }

        // 4. X axis labels
        ctx.fillStyle = '#6e7681';
        ctx.font = '10px JetBrains Mono, monospace';
        [
            { off: startOff, align: 'left' },
            { off: Math.round(startOff / 2), align: 'center' },
            { off: 0, align: 'right' }
        ].forEach(t => {
            ctx.textAlign = t.align;
            ctx.fillText(t.off === 0 ? 'T-0s (DET)' : `T${t.off}s`, xFor(t.off), cssH - 6);
        });

        // 5. Synchronized Time Machine Playback Cursor
        const cx = xFor(this.currentOffset);
        ctx.save();
        ctx.strokeStyle = '#f59e0b';
        ctx.lineWidth = 1.5;
        ctx.setLineDash([4, 2]);
        ctx.beginPath();
        ctx.moveTo(cx, padT);
        ctx.lineTo(cx, padT + plotH);
        ctx.stroke();
        ctx.restore();
    },

    renderProcessTable(procs, missingReason) {
        const tbody = document.getElementById('inv-procs-tbody');
        if (!tbody) return;
        if (missingReason) {
            tbody.innerHTML = `<tr><td colspan="5" class="state-cell">${CloudCore.esc(missingReason)}</td></tr>`;
            return;
        }
        if (!procs || procs.length === 0) {
            tbody.innerHTML = '<tr><td colspan="5" class="state-cell">No process metrics captured at this sample offset.</td></tr>';
            return;
        }
        tbody.innerHTML = procs.map(p => `
            <tr>
                <td class="mono">${CloudCore.esc(p.pid)}</td>
                <td style="color:${Number(p.cpu) >= 50 ? 'var(--accent-red)' : 'var(--text-primary)'}; font-weight:600;">${CloudCore.esc(p.name)}</td>
                <td style="color:var(--accent-cyan);">${CloudCore.esc(p.cpu)}%</td>
                <td>${CloudCore.esc(p.mem)}%</td>
                <td class="mono-sub">${CloudCore.esc(p.status || '--')}</td>
            </tr>
        `).join('');
    },

    renderTopProcessesFooter() {
        const el = document.getElementById('inv-top-procs-footer');
        if (!el) return;
        const top = this.recon.analysis?.top_processes || [];
        if (top.length === 0) {
            el.innerHTML = '<span class="panel-sub-note">No recurring top processes recorded across this snapshot window.</span>';
            return;
        }
        el.innerHTML = `
            <span class="panel-sub-note">TOP NON-IDLE PROCESSES (COMBINED PER-SAMPLE GROUP SUM · PID 0 EXCLUDED):</span>
            <div class="badge-cluster">
                ${top.slice(0, 5).map(p => `
                    <button type="button" class="console-btn" data-jump-offset="${CloudCore.esc(p.cpu_peak_offset)}"
                            title="Jump to peak CPU offset T${CloudCore.esc(p.cpu_peak_offset)}s (single-PID peak: ${CloudCore.esc(p.single_pid_cpu_peak ?? p.cpu_peak)}%)">
                        ${CloudCore.esc(p.name)}${p.max_concurrent_pids > 1 ? ` (${CloudCore.esc(p.max_concurrent_pids)} PIDs)` : ''} · CPU pk ${CloudCore.esc(p.cpu_peak)}% / avg ${CloudCore.esc(p.cpu_avg)}% · RAM ${CloudCore.esc(p.mem_peak)}%
                    </button>
                `).join('')}
            </div>
        `;
    },

    renderAnalysis() {
        const el = document.getElementById('inv-analysis-body');
        if (!el) return;
        const a = this.recon.analysis || {};

        const confirmedHtml = (a.confirmed_observations || []).map(item => `
            <div class="analysis-finding-item">
                <div class="finding-head">
                    <span class="verification-tag ${CloudCore.esc(item.tier)}">${CloudCore.esc(item.tier)}</span>
                    <span class="mono-sub">${CloudCore.esc(item.category)}</span>
                    ${item.offset_seconds != null ? `<button type="button" class="jump-chip" data-jump-offset="${CloudCore.esc(item.offset_seconds)}">T${CloudCore.esc(item.offset_seconds)}s ↗</button>` : ''}
                </div>
                <div class="finding-text">${CloudCore.esc(item.statement)}</div>
            </div>
        `).join('');

        const corrHtml = (a.evidence_correlations || []).length === 0
            ? '<div class="state-box empty-state">No threshold crossings or secondary correlations detected in recorded telemetry.</div>'
            : (a.evidence_correlations || []).map(item => `
                <div class="analysis-finding-item">
                    <div class="finding-head">
                        <span class="status-pill ${CloudCore.esc(item.severity)}">${CloudCore.esc(item.severity)}</span>
                        <span class="mono-sub">${CloudCore.esc(item.category)}</span>
                        ${item.offset_seconds != null ? `<button type="button" class="jump-chip" data-jump-offset="${CloudCore.esc(item.offset_seconds)}">T${CloudCore.esc(item.offset_seconds)}s ↗</button>` : ''}
                    </div>
                    <div class="finding-text">${CloudCore.esc(item.summary)}</div>
                </div>
            `).join('');

        const factorsHtml = (a.suspected_contributing_factors || []).map(f => `
            <div class="analysis-finding-item suspected-box">
                <div class="finding-head">
                    <span class="status-pill ${f.confidence === 'SUSPECTED' ? 'WARN' : 'OFFLINE'}">${CloudCore.esc(f.confidence)}</span>
                    <strong style="color:var(--text-primary); font-size:0.8rem;">${CloudCore.esc(f.title)}</strong>
                    ${f.supporting_offset != null ? `<button type="button" class="jump-chip" data-jump-offset="${CloudCore.esc(f.supporting_offset)}">T${CloudCore.esc(f.supporting_offset)}s ↗</button>` : ''}
                </div>
                <div class="finding-text">${CloudCore.esc(f.rationale)}</div>
            </div>
        `).join('');

        el.innerHTML = `
            <div class="forensic-alert warn" style="margin-bottom:0.9rem;">
                <strong>FORENSIC BOUNDARY:</strong> ${CloudCore.esc(a.disclaimer || '')}
            </div>
            <div class="analysis-exec-summary">${CloudCore.esc(a.executive_summary || '')}</div>

            <div class="analysis-section-lbl">// 1. CONFIRMED &amp; DIRECTLY OBSERVED EVIDENCE</div>
            <div class="analysis-list">${confirmedHtml}</div>

            <div class="analysis-section-lbl">// 2. CHRONOLOGICAL EVIDENCE CORRELATIONS</div>
            <div class="analysis-list">${corrHtml}</div>

            <div class="analysis-section-lbl">// 3. POSSIBLE CONTRIBUTING FACTORS (SUSPECTED — NON-DEFINITIVE)</div>
            <div class="analysis-list">${factorsHtml}</div>
        `;
    },

    renderTimeline() {
        const el = document.getElementById('inv-timeline-list');
        const cntEl = document.getElementById('inv-timeline-count');
        const events = this.recon.timeline || [];

        if (cntEl) cntEl.innerText = `${events.length} event(s) · Click event to scrub`;
        if (!el) return;
        if (events.length === 0) {
            el.innerHTML = '<div class="state-box empty-state">No timeline events were attached to this cloud incident.</div>';
            return;
        }

        el.innerHTML = events.map((ev, idx) => {
            const localLabel = ev.timestamp_iso
                ? CloudCore.formatLocalDateTime(ev.timestamp_iso)
                : '--';
            const utcLabel = ev.timestamp_iso
                ? CloudCore.formatUtcTime(ev.timestamp_iso)
                : (ev.event_time || '--');
            return `
            <div class="timeline-step-node inv-timeline-item ${CloudCore.esc(ev.severity)}"
                 id="inv-tl-node-${idx}" data-jump-offset="${CloudCore.esc(ev.offset_seconds)}"
                 data-offset="${CloudCore.esc(ev.offset_seconds)}" role="button" tabindex="0">
                <div class="node-indicator">●</div>
                <div class="node-body">
                    <div class="node-time">
                        ${CloudCore.esc(localLabel)} · ${CloudCore.esc(utcLabel)} UTC (T${CloudCore.esc(ev.offset_seconds)}s)
                        [${CloudCore.esc(ev.category)}]
                        <span class="status-pill ${CloudCore.esc(ev.severity)}" style="margin-left:0.35rem;">${CloudCore.esc(ev.severity)}</span>
                    </div>
                    <div class="node-text">${CloudCore.esc(ev.message)}</div>
                </div>
            </div>
            `;
        }).join('');
    },

    highlightTimelineAt(targetOffset) {
        const events = this.recon?.timeline || [];
        events.forEach((ev, idx) => {
            const el = document.getElementById(`inv-tl-node-${idx}`);
            if (!el) return;
            if (Math.abs(Number(ev.offset_seconds) - targetOffset) <= 10) {
                el.classList.add('active');
            } else {
                el.classList.remove('active');
            }
        });
    },

    renderRelationshipMap() {
        const stage = document.getElementById('inv-relationship-map');
        const discEl = document.getElementById('inv-map-disclaimer');
        const mapData = this.recon.relationship_map || { nodes: [], links: [] };
        if (discEl && mapData.disclaimer) discEl.innerText = mapData.disclaimer;
        if (!stage) return;

        const allNodes = Array.isArray(mapData.nodes) ? mapData.nodes : [];
        const allLinks = Array.isArray(mapData.links) ? mapData.links : [];
        if (allNodes.length === 0) {
            stage.innerHTML = '<div class="state-box empty-state">No event relationship graph recorded for this incident.</div>';
            return;
        }

        // Filter nodes by category while always keeping n_end visible
        const nodes = this.mapFilter === 'ALL'
            ? allNodes
            : allNodes.filter(n => n.id === 'n_end' || (n.category || '').toUpperCase() === this.mapFilter);
        const visibleIds = new Set(nodes.map(n => n.id));
        const links = allLinks.filter(l => visibleIds.has(l.source) && visibleIds.has(l.target));

        const positions = this._computeMapPositions(nodes);
        const width = 560;
        const height = 270;

        let svg = `<svg id="inv-rel-svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" style="transform:scale(${this.mapZoom}); transform-origin:center center; transition:transform 0.15s ease;">
            <defs>
                <marker id="inv-arrow" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                    <path d="M 0 0 L 10 5 L 0 10 z" fill="#f59e0b" />
                </marker>
                <marker id="inv-arrow-hi" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                    <path d="M 0 0 L 10 5 L 0 10 z" fill="#00d2ff" />
                </marker>
            </defs>`;

        // Render Links
        links.forEach(lk => {
            const s = positions[lk.source];
            const t = positions[lk.target];
            if (!s || !t) return;
            const highlighted = this.selectedNodeId && (lk.source === this.selectedNodeId || lk.target === this.selectedNodeId);
            const mx = (s.x + t.x) / 2;
            const my = (s.y + t.y) / 2 - 6;
            svg += `
                <line x1="${s.x}" y1="${s.y}" x2="${t.x}" y2="${t.y}"
                      stroke="${highlighted ? '#00d2ff' : '#f59e0b'}"
                      stroke-width="${highlighted ? '2.2' : '1.4'}"
                      stroke-dasharray="4 3"
                      marker-end="url(#${highlighted ? 'inv-arrow-hi' : 'inv-arrow'})" />
                <text x="${mx}" y="${my}" text-anchor="middle" fill="#8b949e"
                      font-family="JetBrains Mono, monospace" font-size="8.5">${CloudCore.esc(lk.label || '')}</text>
            `;
        });

        // Render Interactive Nodes
        nodes.forEach(node => {
            const pos = positions[node.id] || { x: width / 2, y: height / 2 };
            const sev = (node.severity || 'INFO').toUpperCase();
            const isSelected = node.id === this.selectedNodeId;
            const strokeColor = isSelected
                ? '#00d2ff'
                : (sev === 'CRITICAL' ? '#ef4444' : (sev === 'WARN' ? '#f59e0b' : '#38bdf8'));

            svg += `
                <g class="inv-map-node" data-map-node-id="${CloudCore.esc(node.id)}"
                   transform="translate(${pos.x}, ${pos.y})" style="cursor:pointer;">
                    <rect x="-76" y="-22" width="152" height="44" rx="2"
                          fill="${isSelected ? '#162230' : '#11161d'}"
                          stroke="${strokeColor}" stroke-width="${isSelected ? '2.2' : '1.4'}" />
                    <text x="0" y="-4" text-anchor="middle" fill="#e6edf3"
                          font-family="JetBrains Mono, monospace" font-size="9.5" font-weight="bold">
                        ${CloudCore.esc((node.label || '').slice(0, 22))}
                    </text>
                    <text x="0" y="11" text-anchor="middle" fill="#8b949e"
                          font-family="JetBrains Mono, monospace" font-size="8">
                        ${CloudCore.esc(node.evidence_tier || 'OBSERVED')}${node.offset_seconds != null ? ` · T${CloudCore.esc(node.offset_seconds)}s` : ''}
                    </text>
                </g>
            `;
        });

        svg += '</svg>';
        stage.innerHTML = svg;
    },

    _computeMapPositions(nodes) {
        const positions = {};
        if (nodes.length === 1) {
            positions[nodes[0].id] = { x: 280, y: 135 };
            return positions;
        }
        const endNode = nodes.find(n => n.id === 'n_end') || nodes[nodes.length - 1];
        const signals = nodes.filter(n => n.id !== endNode.id);
        positions[endNode.id] = { x: 455, y: 135 };

        if (signals.length === 1) {
            positions[signals[0].id] = { x: 135, y: 135 };
            return positions;
        }
        const topPad = 42;
        const botPad = 228;
        const stepY = (botPad - topPad) / Math.max(1, signals.length - 1);
        signals.forEach((n, idx) => {
            const colX = signals.length > 3 && idx % 2 === 1 ? 255 : 115;
            positions[n.id] = { x: colX, y: Math.round(topPad + idx * stepY) };
        });
        return positions;
    },

    updateMapZoom() {
        const svg = document.getElementById('inv-rel-svg');
        const btn = document.getElementById('map-zoom-reset');
        if (svg) svg.style.transform = `scale(${this.mapZoom})`;
        if (btn) btn.innerText = `${Math.round(this.mapZoom * 100)}%`;
    },

    selectMapNode(nodeId) {
        this.selectedNodeId = nodeId;
        this.renderRelationshipMap();

        const inspector = document.getElementById('inv-node-inspector');
        const nodes = this.recon?.relationship_map?.nodes || [];
        const node = nodes.find(n => n.id === nodeId);
        if (!inspector || !node) return;

        inspector.innerHTML = `
            <div class="finding-head" style="margin-bottom:0.4rem;">
                <span class="verification-tag ${CloudCore.esc(node.evidence_tier || 'OBSERVED')}">${CloudCore.esc(node.evidence_tier || 'OBSERVED')}</span>
                <span class="status-pill ${CloudCore.esc(node.severity || 'INFO')}">${CloudCore.esc(node.severity || 'INFO')}</span>
                <strong style="color:var(--text-primary);">${CloudCore.esc(node.label)}</strong>
                <span class="mono-sub">[${CloudCore.esc(node.category)}]</span>
                ${node.offset_seconds != null ? `<button type="button" class="jump-chip" data-jump-offset="${CloudCore.esc(node.offset_seconds)}">JUMP TO T${CloudCore.esc(node.offset_seconds)}s ↗</button>` : ''}
            </div>
            <div class="finding-text">${CloudCore.esc(node.detail || 'Observed near incident window.')}</div>
        `;
    },

    renderLimitations() {
        const el = document.getElementById('inv-limitations-body');
        if (!el) return;
        const lims = this.recon.analysis?.analysis_limitations || [];
        el.innerHTML = `<ul class="inv-limitations-list">${lims.map(l => `<li>${CloudCore.esc(l)}</li>`).join('')}</ul>`;
    }
};

document.addEventListener('DOMContentLoaded', () => CloudIncidentDetail.init());
