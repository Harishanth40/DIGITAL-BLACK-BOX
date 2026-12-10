/* Operator Account & Security Page Controller */
const AccountPage = {
    init() {
        document.getElementById('form-account-profile')?.addEventListener('submit', (e) => {
            e.preventDefault();
            this.saveProfile();
        });
        CloudCore.registerRefresh(() => this.load());
        this.load();
    },

    async load() {
        const errBox = document.getElementById('account-error');
        if (errBox) errBox.style.display = 'none';
        try {
            const data = await CloudCore.apiFetch('/api/cloud/me');
            const prof = data.profile || {};
            const createdEl = document.getElementById('account-created-at');
            if (createdEl) {
                createdEl.innerText = prof.created_at
                    ? CloudCore.formatLocalDateTime(prof.created_at)
                    : 'Not recorded';
            }
            const nameInput = document.getElementById('account-display-name');
            if (nameInput && prof.display_name !== undefined && document.activeElement !== nameInput) {
                nameInput.value = prof.display_name || '';
            }
        } catch (err) {
            if (errBox) {
                errBox.style.display = 'block';
                errBox.innerText = `Unable to load account details: ${err.message}`;
            }
        }
    },

    async saveProfile() {
        const msgBox = document.getElementById('account-save-msg');
        const displayName = (document.getElementById('account-display-name')?.value || '').trim();
        if (msgBox) {
            msgBox.style.display = 'block';
            msgBox.innerHTML = '<div class="state-box loading-state">Updating profile...</div>';
        }
        try {
            await CloudCore.apiFetch('/api/cloud/account', {
                method: 'PATCH',
                body: { display_name: displayName }
            });
            if (msgBox) {
                msgBox.innerHTML = '<div class="forensic-alert info">Operator display name updated.</div>';
            }
        } catch (err) {
            if (msgBox) {
                msgBox.innerHTML = `<div class="forensic-alert error">${CloudCore.esc(err.message)}</div>`;
            }
        }
    }
};

document.addEventListener('DOMContentLoaded', () => AccountPage.init());
