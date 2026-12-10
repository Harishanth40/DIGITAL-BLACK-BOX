/* Live Telemetry Monitoring Page Controller */
const MonitoringPage = {
    deviceId: '',
    range: '1h',
    page: 1,
    pageSize: 20,

    async init() {
        const root = document.getElementById('monitoring-root');
        this.deviceId = root ? (root.dataset.initialDevice || '') : '';

        const devSelect = document.getElementById('mon-device-select');
        if (devSelect) {
            devSelect.addEventListener('change', () => {
                this.deviceId = devSelect.value;
                this.page = 1;
                this.loadTelemetry();
            });
        }

        document.querySelectorAll('#mon-range-buttons .range-btn').forEach(btn => {
            btn.addEventListener('click', () => {
                document.querySelectorAll('#mon-range-buttons .range-btn').forEach(b => b.classList.remove('active'));
                btn.classList.add('active');
                this.range = btn.dataset.range || '1h';
                this.page = 1;
                this.loadTelemetry();
            });
        });

        document.getElementById('mon-prev-btn')?.addEventListener('click', () => {
            if (this.page > 1) {
                this.page -= 1;
                this.loadTelemetry();
            }
        });
        document.getElementById('mon-next-btn')?.addEventListener('click', () => {
            this.page += 1;
            this.loadTelemetry();
        });

        await this.loadDeviceChoices();
        CloudCore.registerRefresh(() => this.loadTelemetry());
        await this.loadTelemetry();
    },

    async loadDeviceChoices() {
        const sel = document.getElementById('mon-device-select');
        if (!sel) return;
        try {
            const data = await CloudCore.apiFetch('/api/cloud/devices');
            const devices = data.devices || [];
            sel.innerHTML = '<option value="">ALL FLEET DEVICES</option>' +
                devices.map(d => `<option value="${CloudCore.esc(d.id)}">${CloudCore.esc(d.label)} [${CloudCore.esc(CloudCore.connectivityLabel(d.connectivity_status))}]</option>`).join('');
            if (this.deviceId) {
                sel.value = this.deviceId;
            }
        } catch (_) {
            // Keep default ALL option if devices call fails
        }
    },

    async loadTelemetry() {
        const errBox = document.getElementById('monitoring-error');
        if (errBox) errBox.style.display = 'none';

        const params = new URLSearchParams({
            range: this.range,
            page: String(this.page),
            page_size: String(this.pageSize)
        });
        if (this.deviceId) params.set('device_id', this.deviceId);

        try {
            const data = await CloudCore.apiFetch(`/api/cloud/telemetry?${params.toString()}`);
            this.renderFreshness(data.freshness, data.time_range);
            this.renderCharts(data.chart_series || [], data.time_range || {});
            this.renderTable(data.telemetry_batches || [], data.pagination || {});
        } catch (err) {
            if (errBox) {
                errBox.style.display = 'block';
                errBox.innerText = `Unable to load telemetry: ${err.message}`;
            }
        }
    },

    renderFreshness(freshness, tr) {
        const pill = document.getElementById('mon-freshness-pill');
        const meta = document.getElementById('mon-freshness-meta');
        const status = (freshness && freshness.status) || 'UNAVAILABLE';
        if (pill) {
            pill.className = `freshness-pill ${status}`;
            pill.innerText = CloudCore.freshnessLabel(status);
        }
        if (meta) {
            if (status === 'UNAVAILABLE') {
                meta.innerText = `No recorded telemetry batches in ${(tr && tr.label) || 'selected range'}.`;
            } else {
                meta.innerText = `Latest batch: ${CloudCore.formatLocalDateTime(freshness.latest_window_end)} (${CloudCore.formatAge(freshness.age_seconds)})`;
            }
        }
    },

    renderCharts(series, tr) {
        const gapSec = Math.max(240, (tr.bucket_seconds || 60) * 4);
        const spanSec = this.range === '1h' ? 3600 : (this.range === '24h' ? 86400 : 7 * 86400);

        CloudCharts.renderSeries('mon-chart-cpu', series, {
            primaryKey: 'cpu_avg', secondaryKey: 'cpu_max', primaryLabel: 'AVG', secondaryLabel: 'PEAK',
            primaryColor: '#00d2ff', secondaryColor: '#f59e0b', unit: '%', fixedMax: 100, gapSeconds: gapSec, spanSeconds: spanSec
        });
        CloudCharts.renderSeries('mon-chart-mem', series, {
            primaryKey: 'memory_avg', secondaryKey: 'memory_max', primaryLabel: 'AVG', secondaryLabel: 'PEAK',
            primaryColor: '#10b981', secondaryColor: '#f59e0b', unit: '%', fixedMax: 100, gapSeconds: gapSec, spanSeconds: spanSec
        });
        CloudCharts.renderSeries('mon-chart-disk', series, {
            primaryKey: 'disk_avg', secondaryKey: 'disk_max', primaryLabel: 'AVG', secondaryLabel: 'PEAK',
            primaryColor: '#38bdf8', secondaryColor: '#f59e0b', unit: '%', fixedMax: 100, gapSeconds: gapSec, spanSeconds: spanSec
        });
        CloudCharts.renderSeries('mon-chart-net', series, {
            primaryKey: 'net_recv_kbps', secondaryKey: 'net_sent_kbps', primaryLabel: 'RX', secondaryLabel: 'TX',
            primaryColor: '#00d2ff', secondaryColor: '#f59e0b', unit: ' KB/s', fixedMax: null, gapSeconds: gapSec, spanSeconds: spanSec
        });

        const last = series.length ? series[series.length - 1] : null;
        document.getElementById('mon-stat-cpu').innerText = last ? `${last.cpu_avg}% / ${last.cpu_max}%` : 'NO DATA';
        document.getElementById('mon-stat-mem').innerText = last ? `${last.memory_avg}% / ${last.memory_max}%` : 'NO DATA';
        document.getElementById('mon-stat-disk').innerText = last ? `${last.disk_avg}% / ${last.disk_max}%` : 'NO DATA';
        document.getElementById('mon-stat-net').innerText = last ? `↑${last.net_sent_kbps} / ↓${last.net_recv_kbps} KB/s` : 'NO DATA';
    },

    renderTable(batches, pag) {
        const tbody = document.getElementById('mon-batches-tbody');
        const info = document.getElementById('mon-page-info');
        const prevBtn = document.getElementById('mon-prev-btn');
        const nextBtn = document.getElementById('mon-next-btn');

        if (info) {
            info.innerText = `Page ${pag.page || 1} of ${pag.total_pages || 1} (${pag.total_items || 0} batches)`;
        }
        if (prevBtn) prevBtn.disabled = !pag.has_prev;
        if (nextBtn) nextBtn.disabled = !pag.has_next;

        if (!tbody) return;
        if (batches.length === 0) {
            tbody.innerHTML = '<tr><td colspan="7" class="state-cell">No recorded telemetry batches found in this time range.</td></tr>';
            return;
        }

        tbody.innerHTML = batches.map(b => {
            const sTs = Date.parse(b.window_start) || 0;
            const eTs = Date.parse(b.window_end) || 0;
            const winSec = sTs && eTs ? Math.max(0, Math.round((eTs - sTs) / 1000)) : 60;
            return `
                <tr>
                    <td>${CloudCore.esc(CloudCore.formatLocalDateTime(b.window_end))}</td>
                    <td>${winSec}s</td>
                    <td>${CloudCore.esc(b.sample_count)}</td>
                    <td>${CloudCore.esc(b.cpu_avg)}% / ${CloudCore.esc(b.cpu_max)}%</td>
                    <td>${CloudCore.esc(b.memory_avg)}% / ${CloudCore.esc(b.memory_max)}%</td>
                    <td>${CloudCore.esc(b.disk_avg)}% / ${CloudCore.esc(b.disk_max)}%</td>
                    <td>↑${CloudCore.formatBytes(b.net_sent_bytes)} / ↓${CloudCore.formatBytes(b.net_recv_bytes)}</td>
                </tr>
            `;
        }).join('');
    }
};

document.addEventListener('DOMContentLoaded', () => MonitoringPage.init());
