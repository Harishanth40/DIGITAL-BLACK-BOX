(function () {
    let errBox = null;
    let overBanner = null;
    let featuresEl = null;
    let previewBox = null;
    let auditBody = null;
    let previewButtons = [];
    let previewEndpoint = "/api/cloud/billing/preview-change";
    let previewInFlight = false;

    function showError(msg) {
        if (!errBox) return;
        errBox.textContent = msg || "Unable to load billing details.";
        errBox.style.display = "block";
    }

    function clearError() {
        if (!errBox) return;
        errBox.style.display = "none";
        errBox.textContent = "";
    }

    function formatSigned(val, suffix) {
        const n = Number(val || 0);
        const sfx = suffix || "";
        if (n > 0) return `+${n}${sfx}`;
        if (n < 0) return `${n}${sfx}`;
        return `0${sfx}`;
    }

    function makeKvRow(label, value, valueColor) {
        const row = document.createElement("div");
        row.className = "kv-row";
        const k = document.createElement("span");
        k.className = "kv-k";
        k.textContent = label;
        const v = document.createElement("span");
        v.className = "kv-v";
        if (valueColor) {
            v.style.color = valueColor;
        }
        v.textContent = value;
        row.append(k, v);
        return row;
    }

    function makeFeatureTagsRow(label, items, tagClass) {
        const row = document.createElement("div");
        row.className = "kv-row";
        const k = document.createElement("span");
        k.className = "kv-k";
        k.textContent = label;
        const wrap = document.createElement("div");
        wrap.className = "billing-feature-tags";
        items.forEach((feat) => {
            const tag = document.createElement("span");
            tag.className = `billing-feature-tag ${tagClass}`;
            tag.textContent = feat;
            wrap.appendChild(tag);
        });
        row.append(k, wrap);
        return row;
    }

    function setActivePreviewButton(planCode) {
        previewButtons.forEach((btn) => {
            const isMatch = (btn.getAttribute("data-plan-code") || "").toUpperCase() === planCode;
            btn.classList.toggle("active", isMatch);
            btn.setAttribute("aria-pressed", isMatch ? "true" : "false");
        });
    }

    function setPreviewButtonsDisabled(disabled) {
        previewButtons.forEach((btn) => {
            btn.disabled = !!disabled;
        });
    }

    function renderEntitlement(ent, cap) {
        const planName = document.getElementById("bill-plan-name");
        const planPrice = document.getElementById("bill-plan-price");
        const planStatus = document.getElementById("bill-plan-status");
        const planSource = document.getElementById("bill-plan-source");
        const devUsage = document.getElementById("bill-device-usage");
        const devSlots = document.getElementById("bill-device-slots");
        const retDays = document.getElementById("bill-retention-days");
        const incCap = document.getElementById("bill-incident-cap");
        const usagePct = document.getElementById("bill-usage-pct");
        const usageBar = document.getElementById("bill-usage-bar");
        const storageEst = document.getElementById("bill-storage-est");

        if (planName) planName.textContent = ent.plan_name.toUpperCase();
        if (planPrice) {
            planPrice.textContent = ent.beta_grandfathered
                ? `${ent.price_display} (Complimentary Beta Access)`
                : ent.price_display;
        }
        if (planStatus) planStatus.textContent = ent.status;
        if (planSource) {
            planSource.textContent = ent.beta_grandfathered
                ? "Closed Beta grandfathered access"
                : `Source: ${ent.entitlement_source}`;
        }

        const u = ent.usage;
        if (devUsage) devUsage.textContent = `${u.active_devices} / ${u.max_active_devices}`;
        if (devSlots) {
            devSlots.textContent = u.over_device_quota
                ? `${u.excess_active_devices} over limit (new pairing paused)`
                : `${u.remaining_device_slots} slot(s) remaining · ${u.revoked_devices} revoked`;
        }
        if (retDays) retDays.textContent = `${ent.limits.telemetry_retention_days} days`;
        if (incCap) {
            incCap.textContent = `Incidents: ${ent.limits.incident_retention_days}d · max ${ent.limits.max_incidents_per_device}/device`;
        }
        if (usagePct) usagePct.textContent = `${u.utilization_percent}%`;
        if (usageBar) {
            usageBar.style.width = `${Math.min(100, u.utilization_percent)}%`;
            usageBar.className = "meter-bar-fill " + (u.over_device_quota ? "critical" : (u.utilization_percent >= 80 ? "warning" : ""));
        }

        if (overBanner) {
            if (u.over_device_quota) {
                overBanner.textContent =
                    `OVER ACTIVE DEVICE QUOTA: You have ${u.active_devices} active device(s) on the ${ent.plan_name} plan (limit ${u.max_active_devices}). Existing devices and telemetry remain preserved, but new device enrollments are blocked until you revoke ${u.excess_active_devices} device(s) or upgrade.`;
                overBanner.style.display = "block";
            } else {
                overBanner.style.display = "none";
            }
        }

        if (storageEst && cap) {
            storageEst.textContent = `~${cap.total_mb_per_device} MB/device (max ~${cap.max_account_mb} MB for ${cap.max_active_devices} devices)`;
        }

        if (featuresEl) {
            featuresEl.textContent = "";
            const rows = [
                ["Live Monitoring & Incident Summaries", true],
                ["Full 5-Minute Cloud Time Machine", !!ent.features.cloud_time_machine],
                ["Forensic PDF Report Export", !!ent.features.forensic_pdf_export],
                ["Forensic JSON Report Export", !!ent.features.forensic_json_export],
                ["Fleet Reliability Analytics", !!ent.features.fleet_analytics]
            ];
            rows.forEach(([label, enabled]) => {
                featuresEl.appendChild(
                    makeKvRow(
                        `${label}:`,
                        enabled ? "ENABLED" : "LOCKED (UPGRADE REQUIRED)",
                        enabled ? "var(--accent-green)" : "var(--accent-amber)"
                    )
                );
            });
        }
    }

    function renderAuditLogs(logs) {
        if (!auditBody) return;
        auditBody.textContent = "";
        if (!Array.isArray(logs) || logs.length === 0) {
            const empty = document.createElement("div");
            empty.className = "state-box empty-state";
            empty.textContent = "No subscription audit records yet. Audit entries appear automatically once the Phase 6A SQL migration is applied.";
            auditBody.appendChild(empty);
            return;
        }
        const wrap = document.createElement("div");
        wrap.className = "table-scroll";
        const tbl = document.createElement("table");
        tbl.className = "proc-table cloud-data-table";
        tbl.innerHTML = "<thead><tr><th>TIME</th><th>ACTION</th><th>PLAN CHANGE</th><th>ACTOR</th></tr></thead>";
        const tbody = document.createElement("tbody");
        logs.forEach((lg) => {
            const tr = document.createElement("tr");
            const tdT = document.createElement("td");
            tdT.textContent = lg.created_at ? CloudCore.formatLocalDateTime(lg.created_at) : "--";
            const tdA = document.createElement("td");
            tdA.textContent = lg.action || "--";
            const tdP = document.createElement("td");
            tdP.textContent = `${lg.previous_plan_code || "NONE"} -> ${lg.new_plan_code || "--"}`;
            const tdC = document.createElement("td");
            tdC.textContent = lg.actor_type || "SYSTEM";
            tr.append(tdT, tdA, tdP, tdC);
            tbody.appendChild(tr);
        });
        tbl.appendChild(tbody);
        wrap.appendChild(tbl);
        auditBody.appendChild(wrap);
    }

    function renderPreview(preview) {
        if (!previewBox) return;
        previewBox.textContent = "";

        const curPlan = preview.current_plan || {};
        const tgtPlan = preview.target_plan || {};
        const direction = String(preview.direction || "PREVIEW").toUpperCase();

        const card = document.createElement("div");
        card.className = "billing-preview-card";
        card.setAttribute("data-preview-plan", preview.target_plan_code || "");
        card.setAttribute("data-preview-direction", direction);

        const header = document.createElement("div");
        header.className = "billing-preview-header";

        const title = document.createElement("h3");
        title.className = "billing-preview-title";
        title.textContent = `${direction} PREVIEW: ${preview.current_plan_code} -> ${preview.target_plan_code}`;

        const pill = document.createElement("span");
        pill.className = "demo-pill";
        pill.textContent = "SIMULATION ONLY // NO CHANGES APPLIED";

        header.append(title, pill);
        card.appendChild(header);

        const kv = document.createElement("div");
        kv.className = "kv-list";

        const curPriceDisp = curPlan.price_display || `${tgtPlan.currency_symbol || "₹"}${preview.current_price_monthly ?? 0}/month`;
        const tgtPriceDisp = tgtPlan.price_display || `${tgtPlan.currency_symbol || "₹"}${preview.target_price_monthly ?? 0}/month`;
        const priceDeltaDisp = preview.price_delta_display || formatSigned(preview.price_delta_monthly, "/month");
        kv.appendChild(
            makeKvRow(
                "MONTHLY PRICE:",
                `${curPriceDisp} -> ${tgtPriceDisp} (${priceDeltaDisp})`,
                preview.price_delta_monthly > 0 ? "var(--accent-cyan)" : "var(--text-primary)"
            )
        );

        const curDevices = curPlan.max_active_devices != null ? curPlan.max_active_devices : "--";
        const tgtDevices = tgtPlan.max_active_devices != null ? tgtPlan.max_active_devices : "--";
        const devColor = preview.over_device_limit_on_target
            ? "var(--accent-amber)"
            : (preview.device_limit_delta > 0 ? "var(--accent-green)" : "var(--text-primary)");
        kv.appendChild(
            makeKvRow(
                "ACTIVE DEVICE QUOTA:",
                `${curDevices} -> ${tgtDevices} active devices (${formatSigned(preview.device_limit_delta)}) · currently ${preview.active_devices ?? 0} active`,
                devColor
            )
        );

        const curRet = curPlan.telemetry_retention_days != null ? `${curPlan.telemetry_retention_days}d` : "--";
        const tgtRet = tgtPlan.telemetry_retention_days != null ? `${tgtPlan.telemetry_retention_days}d` : "--";
        kv.appendChild(
            makeKvRow(
                "TELEMETRY RETENTION:",
                `${curRet} -> ${tgtRet} (${formatSigned(preview.retention_days_delta, "d")})`,
                preview.retention_days_delta > 0
                    ? "var(--accent-green)"
                    : (preview.retention_days_delta < 0 ? "var(--accent-amber)" : "var(--text-primary)")
            )
        );

        const curIncRet = curPlan.incident_retention_days != null ? `${curPlan.incident_retention_days}d` : "--";
        const tgtIncRet = tgtPlan.incident_retention_days != null ? `${tgtPlan.incident_retention_days}d` : "--";
        kv.appendChild(
            makeKvRow(
                "INCIDENT RETENTION:",
                `${curIncRet} -> ${tgtIncRet} (max ${tgtPlan.max_incidents_per_device ?? "--"}/device)`,
                "var(--text-secondary)"
            )
        );

        const gained = Array.isArray(preview.features_gained) ? preview.features_gained : [];
        const restricted = Array.isArray(preview.features_restricted) ? preview.features_restricted : [];
        if (gained.length > 0) {
            kv.appendChild(makeFeatureTagsRow("FEATURES UNLOCKED:", gained, "gained"));
        }
        if (restricted.length > 0) {
            kv.appendChild(makeFeatureTagsRow("FEATURES RESTRICTED:", restricted, "restricted"));
        }
        if (gained.length === 0 && restricted.length === 0) {
            kv.appendChild(
                makeKvRow(
                    "FEATURE CHANGES:",
                    direction === "CURRENT" ? "No change (matches your current plan)" : "No feature entitlement changes",
                    "var(--text-secondary)"
                )
            );
        }

        card.appendChild(kv);

        if (preview.over_device_limit_on_target) {
            const warn = document.createElement("div");
            warn.className = "forensic-alert error";
            warn.setAttribute("role", "alert");
            warn.textContent =
                `OVER TARGET DEVICE QUOTA: You currently have ${preview.active_devices} active device(s), which exceeds the ${tgtPlan.display_name || preview.target_plan_code} limit of ${tgtDevices} by ${preview.excess_devices_on_target}. Existing data stays preserved; new pairing would pause until excess devices are revoked.`;
            card.appendChild(warn);
        }

        const notes = Array.isArray(preview.notes) ? preview.notes : [];
        if (notes.length > 0) {
            const ul = document.createElement("ul");
            ul.className = "billing-preview-notes";
            notes.forEach((note) => {
                const li = document.createElement("li");
                li.textContent = note;
                ul.appendChild(li);
            });
            card.appendChild(ul);
        }

        previewBox.appendChild(card);
    }

    async function requestPlanPreview(targetCode) {
        const target = String(targetCode || "").trim().toUpperCase();
        if (!target || previewInFlight) return;
        previewInFlight = true;
        clearError();
        setActivePreviewButton(target);
        setPreviewButtonsDisabled(true);

        if (previewBox) {
            previewBox.textContent = "";
            const loading = document.createElement("div");
            loading.className = "state-box loading-state";
            loading.textContent = `Simulating ${target} plan impact (read-only)...`;
            previewBox.appendChild(loading);
        }

        try {
            const res = await CloudCore.apiFetch(previewEndpoint, {
                method: "POST",
                body: { target_plan_code: target }
            });
            renderPreview(res);
        } catch (err) {
            const msg = err.message || "Unable to preview plan change.";
            showError(msg);
            if (previewBox) {
                previewBox.textContent = "";
                const box = document.createElement("div");
                box.className = "state-box error-state";
                box.textContent = msg;
                previewBox.appendChild(box);
            }
        } finally {
            previewInFlight = false;
            setPreviewButtonsDisabled(false);
        }
    }

    async function loadBilling() {
        clearError();
        try {
            const data = await CloudCore.apiFetch("/api/cloud/billing");
            renderEntitlement(data.entitlement, data.capacity_estimate);
            renderAuditLogs(data.audit_logs || []);
        } catch (err) {
            showError(err.message || "Unable to load billing summary.");
        }
    }

    function initBillingPage() {
        errBox = document.getElementById("billing-error");
        overBanner = document.getElementById("billing-over-quota-banner");
        featuresEl = document.getElementById("bill-features-list");
        previewBox = document.getElementById("bill-preview-result");
        auditBody = document.getElementById("bill-audit-body");

        const btnWrap = document.getElementById("bill-preview-buttons");
        if (btnWrap && btnWrap.getAttribute("data-preview-endpoint")) {
            previewEndpoint = btnWrap.getAttribute("data-preview-endpoint");
        }

        previewButtons = Array.from(document.querySelectorAll(".billing-preview-btn"));
        previewButtons.forEach((btn) => {
            btn.addEventListener("click", (evt) => {
                evt.preventDefault();
                const target = (btn.getAttribute("data-plan-code") || "").trim().toUpperCase();
                if (!target) return;
                requestPlanPreview(target);
            });
        });

        CloudCore.registerRefresh(loadBilling);
        loadBilling();
    }

    document.addEventListener("DOMContentLoaded", initBillingPage);
})();
