/* ==========================================================================
   DIGITAL BLACK BOX - FLIGHT RECORDER STREAM ENGINE
   ========================================================================== */

const StreamEngine = {
    container: null,
    autoScroll: true,
    filterCategory: 'ALL',
    filterOrigin: 'ALL',

    init() {
        this.container = document.getElementById('flight-recorder-log-view');
        this.filterSelect = document.getElementById('stream-category-filter');
        this.originSelect = document.getElementById('stream-origin-filter');
        this.toggleBtn = document.getElementById('btn-stream-toggle');
        this.clearBtn = document.getElementById('btn-stream-clear');

        if (this.filterSelect) {
            this.filterSelect.addEventListener('change', (e) => {
                this.filterCategory = e.target.value;
                App.fetchStream();
            });
        }

        if (this.originSelect) {
            this.originSelect.addEventListener('change', (e) => {
                this.filterOrigin = e.target.value;
                App.fetchStream();
            });
        }

        if (this.toggleBtn) {
            this.toggleBtn.addEventListener('click', () => {
                this.autoScroll = !this.autoScroll;
                this.toggleBtn.innerText = this.autoScroll ? 'PAUSE AUTO-SCROLL' : 'RESUME AUTO-SCROLL';
                this.toggleBtn.style.color = this.autoScroll ? '' : 'var(--accent-amber)';
            });
        }

        if (this.clearBtn) {
            this.clearBtn.addEventListener('click', () => {
                if (this.container) this.container.innerHTML = '';
            });
        }
    },

    renderEvents(events) {
        if (!this.container) return;
        if (!events || events.length === 0) {
            this.container.innerHTML = '<div class="empty-state-text">No events recorded for the selected filters.</div>';
            return;
        }

        let html = '';
        [...events].reverse().forEach(ev => {
            const originTag = ev.is_simulated ? '<span class="origin-pill SIMULATED">SIM</span> ' : '';
            html += `
                <div class="log-entry-line ${this.escapeHtml(ev.severity)}">
                    <span class="log-ts">${this.escapeHtml(ev.formatted_time)}</span>
                    <span class="log-cat">[${this.escapeHtml(ev.category)}]</span>
                    <span class="log-msg">${originTag}${this.escapeHtml(ev.message)}</span>
                </div>
            `;
        });

        this.container.innerHTML = html;

        if (this.autoScroll) {
            this.container.scrollTop = this.container.scrollHeight;
        }
    },

    escapeHtml(str) {
        return String(str == null ? '' : str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }
};
