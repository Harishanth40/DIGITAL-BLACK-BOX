/* ==========================================================================
   DIGITAL BLACK BOX — INTERACTIVE FORENSIC TELEMETRY CANVAS CHARTS
   Zero external CDN dependencies; renders exact real telemetry with hover HUD
   and honest gap breaks across offline windows.
   ========================================================================== */

const CloudCharts = {
    instances: new Map(),

    escHtml(str) {
        return String(str == null ? '' : str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    },

    formatLocalShort(isoStr, spanSeconds) {
        if (!isoStr) return '--';
        const d = new Date(isoStr);
        if (Number.isNaN(d.getTime())) return String(isoStr);
        if (spanSeconds && spanSeconds > 36 * 3600) {
            return d.toLocaleString(undefined, {
                month: 'short',
                day: '2-digit',
                hour: '2-digit',
                minute: '2-digit',
                hour12: false
            });
        }
        return d.toLocaleTimeString(undefined, {
            hour: '2-digit',
            minute: '2-digit',
            hour12: false
        });
    },

    formatLocalFull(isoStr) {
        if (!isoStr) return '--';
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

    renderSeries(canvasId, points, opts) {
        const canvas = document.getElementById(canvasId);
        if (!canvas) return;

        const wrap = canvas.parentElement;
        let tooltip = wrap ? wrap.querySelector('.chart-tooltip') : null;
        if (wrap && !tooltip) {
            tooltip = document.createElement('div');
            tooltip.className = 'chart-tooltip';
            wrap.appendChild(tooltip);
        }

        const config = Object.assign(
            {
                primaryKey: 'cpu_avg',
                secondaryKey: 'cpu_max',
                primaryLabel: 'AVG',
                secondaryLabel: 'PEAK',
                primaryColor: '#00d2ff',
                secondaryColor: '#f59e0b',
                unit: '%',
                fixedMax: 100,
                gapSeconds: 300,
                spanSeconds: 3600
            },
            opts || {}
        );

        const state = { canvas, tooltip, points: Array.isArray(points) ? points : [], config, hoverIdx: -1 };
        this.instances.set(canvasId, state);

        if (!canvas.dataset.boundHover) {
            canvas.dataset.boundHover = '1';
            canvas.addEventListener('mousemove', (e) => {
                const st = this.instances.get(canvasId);
                if (!st || st.points.length === 0) return;
                const rect = canvas.getBoundingClientRect();
                const mx = e.clientX - rect.left;
                const padL = 42;
                const padR = 14;
                const plotW = Math.max(10, rect.width - padL - padR);
                const rel = Math.max(0, Math.min(1, (mx - padL) / plotW));
                const idx = st.points.length === 1
                    ? 0
                    : Math.round(rel * (st.points.length - 1));
                if (st.hoverIdx !== idx) {
                    st.hoverIdx = idx;
                    this._draw(st);
                }
                this._showTooltip(st, idx, mx, rect.width);
            });
            canvas.addEventListener('mouseleave', () => {
                const st = this.instances.get(canvasId);
                if (!st) return;
                st.hoverIdx = -1;
                if (st.tooltip) st.tooltip.style.display = 'none';
                this._draw(st);
            });
        }

        this._draw(state);
    },

    _showTooltip(state, idx, mx, width) {
        const { tooltip, points, config } = state;
        if (!tooltip || idx < 0 || idx >= points.length) return;
        const p = points[idx];
        const v1 = Number(p[config.primaryKey] || 0);
        const v2 = config.secondaryKey ? Number(p[config.secondaryKey] || 0) : null;
        const tsText = this.formatLocalFull(p.window_end || p.timestamp);
        const samples = p.sample_count != null ? `${p.sample_count} samples` : '';

        tooltip.innerHTML =
            `<div style="color:#f59e0b; font-weight:700;">${this.escHtml(tsText)}</div>` +
            `<div>${this.escHtml(config.primaryLabel)}: <span style="color:${this.escHtml(config.primaryColor)}; font-weight:700;">${v1.toFixed(1)}${this.escHtml(config.unit)}</span></div>` +
            (v2 !== null ? `<div>${this.escHtml(config.secondaryLabel)}: <span style="color:${this.escHtml(config.secondaryColor)}; font-weight:700;">${v2.toFixed(1)}${this.escHtml(config.unit)}</span></div>` : '') +
            (samples ? `<div style="color:#8b949e;">${this.escHtml(samples)}</div>` : '');

        tooltip.style.display = 'block';
        const left = mx > width * 0.6 ? Math.max(6, mx - tooltip.offsetWidth - 12) : Math.min(width - tooltip.offsetWidth - 6, mx + 12);
        tooltip.style.left = `${left}px`;
        tooltip.style.top = '8px';
    },

    _draw(state) {
        const { canvas, points, config, hoverIdx } = state;
        const dpr = window.devicePixelRatio || 1;
        const cssW = Math.max(240, canvas.clientWidth || canvas.width || 520);
        const cssH = Math.max(140, canvas.clientHeight || canvas.height || 180);
        if (canvas.width !== Math.round(cssW * dpr) || canvas.height !== Math.round(cssH * dpr)) {
            canvas.width = Math.round(cssW * dpr);
            canvas.height = Math.round(cssH * dpr);
        }

        const ctx = canvas.getContext('2d');
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

        // Background
        ctx.fillStyle = '#080b0f';
        ctx.fillRect(0, 0, cssW, cssH);

        const padL = 44;
        const padR = 14;
        const padT = 14;
        const padB = 26;
        const plotW = Math.max(10, cssW - padL - padR);
        const plotH = Math.max(10, cssH - padT - padB);

        // Empty state (never fabricate data)
        if (!points || points.length === 0) {
            ctx.strokeStyle = 'rgba(255,255,255,0.05)';
            ctx.strokeRect(padL, padT, plotW, plotH);
            ctx.fillStyle = '#6e7681';
            ctx.font = '11px JetBrains Mono, monospace';
            ctx.textAlign = 'center';
            ctx.fillText('NO TELEMETRY RECORDED IN SELECTED WINDOW', padL + plotW / 2, padT + plotH / 2 + 4);
            return;
        }

        // Determine Y scale
        let maxY = config.fixedMax;
        if (!maxY) {
            let peak = 1;
            points.forEach(p => {
                peak = Math.max(peak, Number(p[config.primaryKey] || 0));
                if (config.secondaryKey) peak = Math.max(peak, Number(p[config.secondaryKey] || 0));
            });
            maxY = Math.ceil(peak * 1.15);
        }

        // Horizontal grid & Y axis labels
        ctx.font = '10px JetBrains Mono, monospace';
        ctx.textAlign = 'right';
        for (let step = 0; step <= 4; step++) {
            const frac = step / 4;
            const y = padT + plotH - frac * plotH;
            ctx.strokeStyle = 'rgba(255, 255, 255, 0.06)';
            ctx.lineWidth = 1;
            ctx.beginPath();
            ctx.moveTo(padL, y);
            ctx.lineTo(padL + plotW, y);
            ctx.stroke();

            ctx.fillStyle = '#6e7681';
            const labelVal = Math.round(frac * maxY);
            ctx.fillText(`${labelVal}${config.unit === '%' ? '%' : ''}`, padL - 6, y + 3);
        }

        const xFor = (i) => points.length === 1
            ? padL + plotW / 2
            : padL + (i / (points.length - 1)) * plotW;
        const yFor = (val) => {
            const clamped = Math.max(0, Math.min(maxY, Number(val || 0)));
            return padT + plotH - (clamped / maxY) * plotH;
        };

        const timestamps = points.map(p => Date.parse(p.window_end || p.timestamp) || 0);
        const gapMs = Math.max(180000, (config.gapSeconds || 300) * 1000);

        const drawLine = (key, color, dashed, fillAlpha) => {
            ctx.save();
            ctx.strokeStyle = color;
            ctx.lineWidth = dashed ? 1.5 : 2;
            if (dashed) ctx.setLineDash([4, 3]);

            let segStart = 0;
            const strokeSegment = (startIdx, endIdx) => {
                ctx.beginPath();
                for (let i = startIdx; i <= endIdx; i++) {
                    const x = xFor(i);
                    const y = yFor(points[i][key]);
                    if (i === startIdx) ctx.moveTo(x, y);
                    else ctx.lineTo(x, y);
                }
                ctx.stroke();

                if (fillAlpha > 0 && endIdx >= startIdx) {
                    ctx.lineTo(xFor(endIdx), padT + plotH);
                    ctx.lineTo(xFor(startIdx), padT + plotH);
                    ctx.closePath();
                    const grad = ctx.createLinearGradient(0, padT, 0, padT + plotH);
                    grad.addColorStop(0, `rgba(0, 210, 255, ${fillAlpha})`);
                    grad.addColorStop(1, 'rgba(0, 210, 255, 0.0)');
                    ctx.fillStyle = grad;
                    ctx.fill();
                }

                if (startIdx === endIdx) {
                    ctx.fillStyle = color;
                    ctx.beginPath();
                    ctx.arc(xFor(startIdx), yFor(points[startIdx][key]), 3, 0, Math.PI * 2);
                    ctx.fill();
                }
            };

            for (let i = 1; i < points.length; i++) {
                if (timestamps[i] - timestamps[i - 1] > gapMs) {
                    strokeSegment(segStart, i - 1);
                    segStart = i;
                }
            }
            strokeSegment(segStart, points.length - 1);
            ctx.restore();
        };

        if (config.secondaryKey) {
            drawLine(config.secondaryKey, config.secondaryColor, true, 0);
        }
        drawLine(config.primaryKey, config.primaryColor, false, 0.16);

        // X axis timestamps (start, mid, end in user local timezone)
        ctx.fillStyle = '#6e7681';
        ctx.font = '10px JetBrains Mono, monospace';
        const tickIndices = points.length === 1
            ? [0]
            : [0, Math.floor((points.length - 1) / 2), points.length - 1];
        tickIndices.forEach((idx, pos) => {
            ctx.textAlign = pos === 0 ? 'left' : (pos === tickIndices.length - 1 ? 'right' : 'center');
            const label = this.formatLocalShort(points[idx].window_end || points[idx].timestamp, config.spanSeconds);
            ctx.fillText(label, xFor(idx), cssH - 8);
        });

        // Hover crosshair
        if (hoverIdx >= 0 && hoverIdx < points.length) {
            const hx = xFor(hoverIdx);
            ctx.save();
            ctx.strokeStyle = 'rgba(245, 158, 11, 0.55)';
            ctx.lineWidth = 1;
            ctx.setLineDash([3, 3]);
            ctx.beginPath();
            ctx.moveTo(hx, padT);
            ctx.lineTo(hx, padT + plotH);
            ctx.stroke();
            ctx.restore();

            ctx.fillStyle = config.primaryColor;
            ctx.beginPath();
            ctx.arc(hx, yFor(points[hoverIdx][config.primaryKey]), 3.5, 0, Math.PI * 2);
            ctx.fill();

            if (config.secondaryKey) {
                ctx.fillStyle = config.secondaryColor;
                ctx.beginPath();
                ctx.arc(hx, yFor(points[hoverIdx][config.secondaryKey]), 3.5, 0, Math.PI * 2);
                ctx.fill();
            }
        }
    }
};
