(function () {
    let errBox = null;
    let overBanner = null;
    let featuresEl = null;
    let previewBox = null;
    let auditBody = null;
    let txBody = null;
    let paymentResultEl = null;
    let betaNoteEl = null;
    let previewButtons = [];
    let checkoutButtons = [];
    let previewEndpoint = "/api/cloud/billing/preview-change";
    let previewInFlight = false;
    let checkoutInFlight = false;
    let currentEntitlement = null;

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

    function showPaymentResult(kind, title, details) {
        if (!paymentResultEl) return;
        paymentResultEl.textContent = "";
        paymentResultEl.className = `billing-result-banner ${kind}`;

        const heading = document.createElement("div");
        heading.className = "billing-result-title";
        heading.textContent = title;
        paymentResultEl.appendChild(heading);

        if (details) {
            const body = document.createElement("div");
            body.className = "billing-result-body";
            body.textContent = details;
            paymentResultEl.appendChild(body);
        }
        paymentResultEl.style.display = "block";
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

    function syncCheckoutButtonsState() {
        const isBeta = !!(currentEntitlement && currentEntitlement.beta_grandfathered);
        const curPlan = currentEntitlement ? String(currentEntitlement.plan_code || "").toUpperCase() : "";
        const curStatus = currentEntitlement ? String(currentEntitlement.status || "").toUpperCase() : "";

        if (betaNoteEl) {
            if (isBeta) {
                betaNoteEl.textContent =
                    "COMPLIMENTARY CLOSED BETA PRO PROTECTION: Your account includes complimentary PRO access (₹0). You do not need to pay for PRO; if you test upgrading to BUSINESS and a test payment fails, your complimentary PRO access stays untouched.";
                betaNoteEl.style.display = "block";
            } else {
                betaNoteEl.style.display = "none";
            }
        }

        checkoutButtons.forEach((btn) => {
            const plan = (btn.getAttribute("data-checkout-plan") || "").toUpperCase();
            if (checkoutInFlight) {
                btn.disabled = true;
                btn.setAttribute("aria-disabled", "true");
                btn.title = "Checkout is currently in progress.";
                return;
            }
            if (isBeta && plan === "PRO") {
                btn.disabled = true;
                btn.setAttribute("aria-disabled", "true");
                btn.title = "Your PRO plan is already included with complimentary beta access.";
                btn.textContent = "PRO INCLUDED (COMPLIMENTARY BETA)";
            } else if (curPlan === plan && curStatus === "ACTIVE") {
                btn.disabled = true;
                btn.setAttribute("aria-disabled", "true");
                btn.title = `Your ${plan} plan is already active.`;
                btn.textContent = `${plan} PLAN ACTIVE`;
            } else {
                btn.disabled = false;
                btn.removeAttribute("aria-disabled");
                btn.removeAttribute("title");
                btn.textContent =
                    plan === "PRO"
                        ? "START TEST CHECKOUT — PRO (₹299/mo)"
                        : "START TEST CHECKOUT — BUSINESS (₹999/mo)";
            }
        });
    }

    function renderEntitlement(ent, cap) {
        currentEntitlement = ent;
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

        syncCheckoutButtonsState();
    }

    function renderPaymentTransactions(txs) {
        if (!txBody) return;
        txBody.textContent = "";
        if (!Array.isArray(txs) || txs.length === 0) {
            const empty = document.createElement("div");
            empty.className = "state-box empty-state";
            empty.textContent = "No Razorpay payment transactions recorded yet. Verified and failed test payments appear here.";
            txBody.appendChild(empty);
            return;
        }
        const wrap = document.createElement("div");
        wrap.className = "table-scroll";
        const tbl = document.createElement("table");
        tbl.className = "proc-table cloud-data-table";
        const thead = document.createElement("thead");
        const headRow = document.createElement("tr");
        ["TIME", "PLAN", "AMOUNT", "STATUS", "VERIFIED", "REFERENCE / NOTE"].forEach((col) => {
            const th = document.createElement("th");
            th.textContent = col;
            headRow.appendChild(th);
        });
        thead.appendChild(headRow);
        tbl.appendChild(thead);

        const tbody = document.createElement("tbody");
        txs.forEach((tx) => {
            const tr = document.createElement("tr");

            const tdTime = document.createElement("td");
            tdTime.textContent = tx.created_at ? CloudCore.formatLocalDateTime(tx.created_at) : "--";

            const tdPlan = document.createElement("td");
            tdPlan.textContent = `${tx.plan_code || "--"}${tx.is_test_mode ? " (TEST)" : ""}`;

            const tdAmt = document.createElement("td");
            tdAmt.textContent = tx.amount_display || `₹${Math.round(Number(tx.amount_minor || 0) / 100)}`;

            const tdStatus = document.createElement("td");
            const badge = document.createElement("span");
            const st = String(tx.status || "PENDING").toUpperCase();
            badge.className =
                "pay-status-badge " +
                (st === "CAPTURED" ? "pay-badge-captured" : (st === "FAILED" ? "pay-badge-failed" : "pay-badge-pending"));
            badge.textContent = st;
            tdStatus.appendChild(badge);

            const tdVer = document.createElement("td");
            tdVer.textContent =
                tx.signature_verified && tx.provider_status_verified
                    ? "HMAC + API"
                    : (st === "FAILED" ? "NOT ACTIVATED" : "PENDING");

            const tdRef = document.createElement("td");
            if (st === "FAILED" && tx.failure_reason) {
                tdRef.textContent = `${tx.failure_code ? tx.failure_code + ": " : ""}${tx.failure_reason}`;
            } else {
                tdRef.textContent = tx.provider_payment_id || tx.provider_subscription_id || "--";
            }

            tr.append(tdTime, tdPlan, tdAmt, tdStatus, tdVer, tdRef);
            tbody.appendChild(tr);
        });
        tbl.appendChild(tbody);
        wrap.appendChild(tbl);
        txBody.appendChild(wrap);
    }

    function renderAuditLogs(logs) {
        if (!auditBody) return;
        auditBody.textContent = "";
        if (!Array.isArray(logs) || logs.length === 0) {
            const empty = document.createElement("div");
            empty.className = "state-box empty-state";
            empty.textContent = "No subscription audit records yet. Audit entries appear automatically for plan and payment transitions.";
            auditBody.appendChild(empty);
            return;
        }
        const wrap = document.createElement("div");
        wrap.className = "table-scroll";
        const tbl = document.createElement("table");
        tbl.className = "proc-table cloud-data-table";
        const thead = document.createElement("thead");
        const headRow = document.createElement("tr");
        ["TIME", "ACTION", "PLAN CHANGE", "ACTOR"].forEach((col) => {
            const th = document.createElement("th");
            th.textContent = col;
            headRow.appendChild(th);
        });
        thead.appendChild(headRow);
        tbl.appendChild(thead);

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

    async function startRazorpayCheckout(planCode) {
        const plan = String(planCode || "").trim().toUpperCase();
        if (!plan || checkoutInFlight) return;
        checkoutInFlight = true;
        clearError();
        syncCheckoutButtonsState();
        showPaymentResult(
            "pending",
            `INITIALIZING RAZORPAY TEST CHECKOUT (${plan})...`,
            "Creating server-side test subscription. Do not refresh the page."
        );

        try {
            const checkout = await CloudCore.apiFetch("/api/cloud/billing/checkout/create", {
                method: "POST",
                body: { plan_code: plan }
            });

            if (!checkout || !checkout.key_id || !String(checkout.key_id).startsWith("rzp_test_")) {
                throw new Error("Server did not return a valid Razorpay test-mode key (rzp_test_*). Checkout aborted.");
            }
            if (typeof window.Razorpay !== "function") {
                throw new Error("Razorpay Checkout script failed to load. Check network access to checkout.razorpay.com.");
            }

            const rzpOptions = {
                key: checkout.key_id,
                subscription_id: checkout.subscription_id,
                name: "Digital Black Box (Test Mode)",
                description: checkout.description || `${plan} Subscription (Test Mode)`,
                prefill: checkout.prefill || {},
                notes: { plan_code: plan, mode: "test_mode" },
                theme: { color: "#00d2ff" },
                modal: {
                    ondismiss: () => {
                        checkoutInFlight = false;
                        syncCheckoutButtonsState();
                        showPaymentResult(
                            "error",
                            "TEST CHECKOUT CANCELLED",
                            "Checkout window was closed before payment completion. Your current plan and data remain unchanged."
                        );
                    }
                },
                handler: async (rzpResponse) => {
                    showPaymentResult(
                        "pending",
                        "VERIFYING PAYMENT SIGNATURE & STATUS...",
                        "Validating cryptographic HMAC signature and confirming payment capture with Razorpay server-side."
                    );
                    try {
                        const verified = await CloudCore.apiFetch("/api/cloud/billing/checkout/verify", {
                            method: "POST",
                            body: {
                                razorpay_payment_id: rzpResponse.razorpay_payment_id,
                                razorpay_subscription_id: rzpResponse.razorpay_subscription_id || checkout.subscription_id,
                                razorpay_signature: rzpResponse.razorpay_signature
                            }
                        });
                        const invPart = verified.provider_invoice_id
                            ? ` · Invoice ID: ${verified.provider_invoice_id}`
                            : "";
                        showPaymentResult(
                            "success",
                            `PAYMENT VERIFIED — ${verified.plan_code} PLAN ACTIVATED (TEST MODE)`,
                            `Payment ID: ${verified.provider_payment_id}${invPart} · Subscription ID: ${verified.provider_subscription_id} · Status: ${verified.subscription_status}.`
                        );
                        await loadBilling();
                    } catch (verErr) {
                        showPaymentResult(
                            "error",
                            "PAYMENT VERIFICATION FAILED",
                            `${verErr.message || "Unable to verify payment."} Your previous plan entitlements were preserved.`
                        );
                        await loadBilling();
                    } finally {
                        checkoutInFlight = false;
                        syncCheckoutButtonsState();
                    }
                }
            };

            const rzp = new window.Razorpay(rzpOptions);
            const reportedFailureKeys = new Set();
            rzp.on("payment.failed", async (failResp) => {
                const errObj = (failResp && failResp.error) || {};
                const metaObj = errObj.metadata || {};
                const failedPayId = String(metaObj.payment_id || "").trim();
                const code = String(errObj.code || "CHECKOUT_PAYMENT_FAILED");
                const desc = String(errObj.description || "Payment was declined in Razorpay Test Mode.");
                const dedupKey = `${checkout.subscription_id || ""}|${failedPayId || code}`;
                if (!reportedFailureKeys.has(dedupKey)) {
                    reportedFailureKeys.add(dedupKey);
                    try {
                        await CloudCore.apiFetch("/api/cloud/billing/checkout/failure", {
                            method: "POST",
                            body: {
                                razorpay_subscription_id: checkout.subscription_id,
                                razorpay_payment_id: failedPayId,
                                error_code: code,
                                error_description: desc
                            }
                        });
                    } catch (_) {
                        // Best-effort failure logging; UI banner always displays clearly
                    }
                }
                showPaymentResult(
                    "error",
                    `PAYMENT FAILED (${code})`,
                    `${desc} Subscription was NOT activated and your existing plan & customer data remain untouched.`
                );
                checkoutInFlight = false;
                syncCheckoutButtonsState();
                await loadBilling();
            });
            rzp.open();
        } catch (err) {
            checkoutInFlight = false;
            syncCheckoutButtonsState();
            showPaymentResult(
                "error",
                "UNABLE TO START TEST CHECKOUT",
                err.message || "Checkout initialization failed. Your current subscription was not modified."
            );
        }
    }

    async function loadBilling() {
        clearError();
        try {
            const data = await CloudCore.apiFetch("/api/cloud/billing");
            renderEntitlement(data.entitlement, data.capacity_estimate);
            renderPaymentTransactions(data.payment_transactions || []);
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
        txBody = document.getElementById("bill-transactions-body");
        paymentResultEl = document.getElementById("bill-payment-result");
        betaNoteEl = document.getElementById("bill-beta-protection-note");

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

        checkoutButtons = Array.from(document.querySelectorAll(".billing-checkout-btn"));
        checkoutButtons.forEach((btn) => {
            btn.addEventListener("click", (evt) => {
                evt.preventDefault();
                const plan = (btn.getAttribute("data-checkout-plan") || "").trim().toUpperCase();
                if (!plan) return;
                startRazorpayCheckout(plan);
            });
        });

        CloudCore.registerRefresh(loadBilling);
        loadBilling();
    }

    document.addEventListener("DOMContentLoaded", initBillingPage);
})();
