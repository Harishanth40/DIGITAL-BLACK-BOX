(function () {
    const root = document.getElementById("onboarding-root");
    const errBox = document.getElementById("onboarding-error");
    const completeBanner = document.getElementById("onboarding-complete-banner");
    const form = document.getElementById("onboarding-pair-form");
    const labelInput = document.getElementById("onb-device-label");
    const genBtn = document.getElementById("btn-onb-generate");
    const codePanel = document.getElementById("onb-code-panel");
    const codeBanner = document.getElementById("onb-code-banner");
    const psCmdEl = document.getElementById("onb-powershell-cmd");
    const copyBtn = document.getElementById("btn-copy-onb-cmd");
    const recheckBtn = document.getElementById("btn-onb-recheck");
    const statusSummary = document.getElementById("onb-status-summary");
    const deviceListEl = document.getElementById("onb-device-list");
    const step3 = document.getElementById("step-3");
    const step3Badge = document.getElementById("step-3-badge");
    const step4 = document.getElementById("step-4");
    const step4Badge = document.getElementById("step-4-badge");

    let currentSupabaseUrl = (root && root.getAttribute("data-supabase-url")) || "";

    function showError(msg) {
        if (!errBox) return;
        errBox.textContent = msg || "Unable to load onboarding status.";
        errBox.style.display = "block";
    }

    function clearError() {
        if (!errBox) return;
        errBox.style.display = "none";
        errBox.textContent = "";
    }

    function buildPowerShellCommand(pairingCode, label, supabaseUrl) {
        const cleanUrl = supabaseUrl || "https://YOUR_PROJECT_REF.supabase.co";
        const safeLabel = (label || "Workstation").replace(/"/g, "");
        return [
            "# Extract the downloaded ZIP, then run the guided installer with your single-use code:",
            "powershell -ExecutionPolicy Bypass -File .\\dbb-installer\\install_agent.ps1 `",
            `  -SupabaseUrl "${cleanUrl}" \``,
            `  -PairingCode "${pairingCode}" \``,
            `  -DeviceLabel "${safeLabel}" \``,
            "  -EnableStartup"
        ].join("\n");
    }

    function renderDeviceList(devices) {
        if (!deviceListEl) return;
        deviceListEl.textContent = "";
        if (!Array.isArray(devices) || devices.length === 0) {
            const empty = document.createElement("div");
            empty.className = "state-box empty-state";
            empty.textContent = "No devices paired yet. Generate a single-use pairing code above and run install_agent.ps1 on your Windows machine.";
            deviceListEl.appendChild(empty);
            return;
        }
        const wrap = document.createElement("div");
        wrap.className = "table-scroll";
        const table = document.createElement("table");
        table.className = "proc-table cloud-data-table";
        table.innerHTML =
            "<thead><tr><th>DEVICE</th><th>REGISTRATION</th><th>CONNECTIVITY</th><th>LAST SEEN</th><th>ACTION</th></tr></thead>";
        const tbody = document.createElement("tbody");
        devices.forEach((d) => {
            const tr = document.createElement("tr");
            const tdName = document.createElement("td");
            tdName.textContent = d.label || "Workstation";

            const tdReg = document.createElement("td");
            tdReg.textContent = d.registration_status || "ACTIVE";

            const tdConn = document.createElement("td");
            tdConn.textContent = d.connectivity_status || "NEVER_SEEN";

            const tdSeen = document.createElement("td");
            tdSeen.textContent = d.last_seen_at
                ? CloudCore.formatLocalDateTime(d.last_seen_at)
                : "Awaiting first batch";

            const tdAct = document.createElement("td");
            const link = document.createElement("a");
            link.className = "panel-action-link";
            link.href = `/cloud/devices/${encodeURIComponent(d.id)}`;
            link.textContent = "INSPECT →";
            tdAct.appendChild(link);

            tr.append(tdName, tdReg, tdConn, tdSeen, tdAct);
            tbody.appendChild(tr);
        });
        table.appendChild(tbody);
        wrap.appendChild(table);
        deviceListEl.appendChild(wrap);
    }

    async function refreshStatus() {
        clearError();
        try {
            const data = await CloudCore.apiFetch("/api/cloud/onboarding/status");
            if (data.supabase_url) {
                currentSupabaseUrl = data.supabase_url;
            }
            if (data.onboarding_complete) {
                if (completeBanner) completeBanner.style.display = "flex";
                if (step3) step3.classList.add("step-done");
                if (step3Badge) {
                    step3Badge.textContent = "PAIRED";
                    step3Badge.className = "step-badge done";
                }
                if (step4) step4.classList.add("step-done");
                if (step4Badge) {
                    step4Badge.textContent = "LIVE TELEMETRY CONFIRMED";
                    step4Badge.className = "step-badge done";
                }
                if (statusSummary) {
                    statusSummary.textContent =
                        `${data.active_devices} active device(s) paired (${data.online_devices} currently online). Telemetry batches are arriving cleanly.`;
                }
            } else if (data.active_devices > 0) {
                if (completeBanner) completeBanner.style.display = "none";
                if (step3) step3.classList.add("step-done");
                if (step3Badge) {
                    step3Badge.textContent = "DEVICE PAIRED";
                    step3Badge.className = "step-badge done";
                }
                if (step4Badge) {
                    step4Badge.textContent = "AWAITING FIRST BATCH (~60s)";
                    step4Badge.className = "step-badge active";
                }
                if (statusSummary) {
                    statusSummary.textContent =
                        `${data.active_devices} active device(s) paired. Waiting for the first 60-second aggregated telemetry batch from the agent.`;
                }
            } else {
                if (completeBanner) completeBanner.style.display = "none";
                if (step4Badge) {
                    step4Badge.textContent = "AWAITING DEVICE";
                    step4Badge.className = "step-badge";
                }
                if (statusSummary) {
                    statusSummary.textContent =
                        "Account ready. Complete Steps 2 and 3 to pair your first Windows workstation.";
                }
            }
            renderDeviceList(data.devices || []);
        } catch (err) {
            showError(err.message || "Unable to verify onboarding status.");
        }
    }

    if (form) {
        form.addEventListener("submit", async (e) => {
            e.preventDefault();
            clearError();
            const label = ((labelInput && labelInput.value) || "Workstation").trim();
            if (genBtn) genBtn.disabled = true;
            try {
                const res = await CloudCore.apiFetch("/api/cloud/pairing-codes", {
                    method: "POST",
                    body: JSON.stringify({ label: label, ttl_minutes: 10 })
                });
                const code = res.pairing_code || "";
                const expiresAt = res.expires_at
                    ? CloudCore.formatLocalDateTime(res.expires_at)
                    : "in 10 minutes";
                if (codeBanner) {
                    codeBanner.textContent = `SINGLE-USE PAIRING CODE: ${code}  (Expires: ${expiresAt})`;
                }
                if (psCmdEl) {
                    psCmdEl.textContent = buildPowerShellCommand(code, label, currentSupabaseUrl);
                }
                if (codePanel) codePanel.style.display = "block";
                if (step3Badge) {
                    step3Badge.textContent = "CODE GENERATED";
                    step3Badge.className = "step-badge active";
                }
            } catch (err) {
                showError(err.message || "Failed to generate pairing code.");
            } finally {
                if (genBtn) genBtn.disabled = false;
            }
        });
    }

    if (copyBtn && psCmdEl) {
        copyBtn.addEventListener("click", async () => {
            try {
                await navigator.clipboard.writeText(psCmdEl.textContent || "");
                copyBtn.textContent = "COPIED";
                setTimeout(() => {
                    copyBtn.textContent = "COPY COMMAND";
                }, 1500);
            } catch (_err) {
                copyBtn.textContent = "SELECT & COPY";
            }
        });
    }

    if (recheckBtn) {
        recheckBtn.addEventListener("click", refreshStatus);
    }

    window.addEventListener("cloud:refresh", refreshStatus);
    refreshStatus();
})();
