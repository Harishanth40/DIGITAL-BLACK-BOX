(function () {
    let errBox = null;
    let overBanner = null;
    let featuresEl = null;
    let previewBox = null;
    let auditBody = null;
    let txBody = null;
    let refundsDisputesSectionEl = null;
    let refundsDisputesBodyEl = null;
    let paymentResultEl = null;
    let betaNoteEl = null;
    let notifSectionEl = null;
    let notifListEl = null;
    let notifCountPillEl = null;
    let upgradeDisclosureEl = null;
    let openCancelBtn = null;
    let reconcileBtn = null;
    let cancelModalEl = null;
    let confirmCancelChk = null;
    let confirmCancelBtn = null;
    let previewButtons = [];
    let checkoutButtons = [];
    let previewEndpoint = "/api/cloud/billing/preview-change";
    let previewInFlight = false;
    let checkoutInFlight = false;
    let lifecycleActionInFlight = false;
    let currentEntitlement = null;
    let currentPaymentMode = "disabled";
    let emergencyKillSwitchActive = false;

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
        const subMeta = (currentEntitlement && currentEntitlement.subscription) || {};
        const retryInProgress = !!subMeta.renewal_retry_in_progress;
        const isLiveMode = currentPaymentMode === "live";

        if (betaNoteEl) {
            if (isBeta) {
                betaNoteEl.textContent = isLiveMode
                    ? "COMPLIMENTARY CLOSED BETA PRO PROTECTION: Your account includes complimentary PRO access (₹0). You do not need to pay for PRO; if you upgrade to BUSINESS and a payment fails or you later cancel BUSINESS, your complimentary PRO access stays untouched."
                    : "COMPLIMENTARY CLOSED BETA PRO PROTECTION: Your account includes complimentary PRO access (₹0). You do not need to pay for PRO; if you test upgrading to BUSINESS and a test payment fails or is later canceled, your complimentary PRO access stays untouched.";
                betaNoteEl.style.display = "block";
            } else {
                betaNoteEl.style.display = "none";
            }
        }

        checkoutButtons.forEach((btn) => {
            const plan = (btn.getAttribute("data-checkout-plan") || "").toUpperCase();
            if (emergencyKillSwitchActive) {
                btn.disabled = true;
                btn.setAttribute("aria-disabled", "true");
                btn.title = "New subscription checkouts are temporarily paused by the operator. Existing subscription management remains active.";
                btn.textContent = `CHECKOUT PAUSED — ${plan}`;
                return;
            }
            if (currentPaymentMode !== "test" && currentPaymentMode !== "live") {
                btn.disabled = true;
                btn.setAttribute("aria-disabled", "true");
                btn.title = "Payment checkout is unavailable.";
                btn.textContent = "PAYMENTS UNAVAILABLE";
                return;
            }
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
            } else if (curPlan === plan && retryInProgress) {
                btn.disabled = true;
                btn.setAttribute("aria-disabled", "true");
                btn.title = "Automatic renewal retry is in progress on Razorpay. Use the Retry Payment link above to avoid duplicate subscriptions.";
                btn.textContent = `${plan} RENEWAL RETRYING`;
            } else if (curPlan === "BUSINESS" && curStatus === "ACTIVE" && plan === "PRO") {
                btn.disabled = true;
                btn.setAttribute("aria-disabled", "true");
                btn.title = "Your BUSINESS plan is currently active. Cancel auto-renewal at period end before moving to PRO.";
                btn.textContent = "INCLUDED IN BUSINESS";
            } else {
                btn.disabled = false;
                btn.removeAttribute("aria-disabled");
                btn.removeAttribute("title");
                if (plan === "BUSINESS" && curPlan === "PRO") {
                    btn.textContent = isLiveMode
                        ? "UPGRADE TO BUSINESS — ₹999/mo"
                        : "UPGRADE TO BUSINESS — ₹999/mo (TEST)";
                } else if (isLiveMode) {
                    btn.textContent =
                        plan === "PRO"
                            ? "SUBSCRIBE TO PRO — ₹299/mo"
                            : "SUBSCRIBE TO BUSINESS — ₹999/mo";
                } else {
                    btn.textContent =
                        plan === "PRO"
                            ? "START TEST CHECKOUT — PRO (₹299/mo)"
                            : "START TEST CHECKOUT — BUSINESS (₹999/mo)";
                }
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
        renderLifecyclePanel(ent);
    }

    function renderLifecyclePanel(ent) {
        const sub = (ent && ent.subscription) || {};
        const badgeEl = document.getElementById("bill-lifecycle-badge");
        const periodEl = document.getElementById("bill-period-range");
        const nextRenEl = document.getElementById("bill-next-renewal");
        const cancelStEl = document.getElementById("bill-cancel-status");
        const provStEl = document.getElementById("bill-provider-status");
        const remEl = document.getElementById("bill-remaining-access");
        const renCntEl = document.getElementById("bill-renewal-count");
        const retryBox = document.getElementById("bill-retry-callout");
        const retryTitle = document.getElementById("bill-retry-title");
        const retryDesc = document.getElementById("bill-retry-desc");
        const retryActions = document.getElementById("bill-retry-actions");

        const provider = String(sub.billing_provider || "NONE").toUpperCase();
        const provStatus = String(sub.provider_status || "NONE").toUpperCase();
        const isRazorpay = provider === "RAZORPAY";
        const isBetaOnly = !!ent.beta_grandfathered && !isRazorpay;
        const cancelAtEnd = !!sub.cancel_at_period_end;
        const remDays = Number(sub.remaining_days || 0);
        const startFmt = sub.current_period_start ? CloudCore.formatLocalDateTime(sub.current_period_start) : null;
        const endFmt = sub.current_period_end ? CloudCore.formatLocalDateTime(sub.current_period_end) : null;
        const nextFmt = sub.next_billing_at ? CloudCore.formatLocalDateTime(sub.next_billing_at) : null;

        if (badgeEl) {
            if (isBetaOnly) {
                badgeEl.textContent = "COMPLIMENTARY BETA";
            } else if (provStatus === "HALTED") {
                badgeEl.textContent = "HALTED // ACTION REQUIRED";
            } else if (provStatus === "PENDING" || ent.status === "PAST_DUE") {
                badgeEl.textContent = "RETRYING PAYMENT";
            } else if (cancelAtEnd) {
                badgeEl.textContent = "CANCELS AT PERIOD END";
            } else if (ent.status === "EXPIRED") {
                badgeEl.textContent = "EXPIRED // FREE PLAN";
            } else if (isRazorpay) {
                badgeEl.textContent = "AUTO-RENEW ACTIVE";
            } else {
                badgeEl.textContent = "NO RECURRING BILLING";
            }
        }

        if (periodEl) {
            if (startFmt && endFmt) {
                periodEl.textContent = `${startFmt} -> ${endFmt}`;
            } else if (endFmt) {
                periodEl.textContent = `Paid through ${endFmt}`;
            } else if (isBetaOnly) {
                periodEl.textContent = "Complimentary Closed Beta (no expiry)";
            } else {
                periodEl.textContent = "No active paid billing period";
            }
        }

        if (nextRenEl) {
            if (isBetaOnly) {
                nextRenEl.textContent = "None (Complimentary Closed Beta — ₹0)";
            } else if (cancelAtEnd && endFmt) {
                nextRenEl.textContent = `Auto-renewal disabled (ends ${endFmt})`;
            } else if (nextFmt && isRazorpay && provStatus !== "HALTED") {
                nextRenEl.textContent = nextFmt;
            } else if (provStatus === "HALTED") {
                nextRenEl.textContent = "Paused (automatic retries exhausted)";
            } else {
                nextRenEl.textContent = "No scheduled renewal";
            }
        }

        if (cancelStEl) {
            if (cancelAtEnd && endFmt) {
                cancelStEl.textContent = `SCHEDULED FOR ${endFmt} (${remDays} day(s) remaining)`;
                cancelStEl.style.color = "var(--accent-amber)";
            } else if (ent.status === "EXPIRED") {
                cancelStEl.textContent = "ENDED (Downgraded non-destructively to FREE)";
                cancelStEl.style.color = "var(--text-secondary)";
            } else if (isBetaOnly) {
                cancelStEl.textContent = "Not applicable (Complimentary Beta)";
                cancelStEl.style.color = "var(--accent-cyan)";
            } else if (isRazorpay) {
                cancelStEl.textContent = "Active auto-renewal";
                cancelStEl.style.color = "var(--accent-green)";
            } else {
                cancelStEl.textContent = "None";
                cancelStEl.style.color = "var(--text-secondary)";
            }
        }

        if (provStEl) {
            provStEl.textContent = isRazorpay
                ? `RAZORPAY // ${provStatus}`
                : (isBetaOnly ? "BETA_COMPLIMENTARY" : "NONE");
        }

        if (remEl) {
            if (isBetaOnly) {
                remEl.textContent = "Complimentary Beta PRO active";
            } else if (remDays > 0 && endFmt) {
                remEl.textContent = `${remDays} day(s) remaining (until ${endFmt})`;
            } else if (sub.in_renewal_grace_window) {
                remEl.textContent = "Renewal webhook pending (syncing...)";
            } else {
                remEl.textContent = "No remaining paid period";
            }
        }

        if (renCntEl) {
            renCntEl.textContent = String(sub.renewal_count || 0);
        }

        if (retryBox && retryTitle && retryDesc && retryActions) {
            const showRetry = isRazorpay && (ent.status === "PAST_DUE" || provStatus === "PENDING" || provStatus === "HALTED");
            if (showRetry) {
                const isHalted = provStatus === "HALTED";
                retryBox.className = "billing-retry-callout" + (isHalted ? " halted" : "");
                retryTitle.textContent = isHalted
                    ? "SUBSCRIPTION HALTED — AUTOMATIC RETRIES EXHAUSTED"
                    : "RENEWAL PAYMENT FAILED — RAZORPAY AUTOMATIC RETRY ACTIVE";
                const accessNote = remDays > 0 && endFmt
                    ? `Your already-paid ${ent.plan_name} access remains active until ${endFmt}. `
                    : "Your paid billing period has expired and FREE limits apply until payment is recovered. ";
                const reasonNote = sub.last_failure_reason
                    ? `Latest reason: ${sub.last_failure_reason}`
                    : "Update your payment method or retry the open invoice on Razorpay to restore seamless auto-renewal.";
                retryDesc.textContent = accessNote + reasonNote;
                retryActions.textContent = "";
                if (sub.payment_retry_url && /^https:\/\/(rzp\.io|api\.razorpay\.com|pages\.razorpay\.com)\//.test(sub.payment_retry_url)) {
                    const link = document.createElement("a");
                    link.className = "pub-btn pub-btn-primary";
                    link.href = sub.payment_retry_url;
                    link.target = "_blank";
                    link.rel = "noopener noreferrer";
                    link.textContent = "RETRY PAYMENT / UPDATE METHOD ON RAZORPAY";
                    retryActions.appendChild(link);
                }
                retryBox.style.display = "block";
            } else {
                retryBox.style.display = "none";
            }
        }

        if (openCancelBtn) {
            if (lifecycleActionInFlight) {
                openCancelBtn.disabled = true;
                openCancelBtn.title = "Subscription request in progress...";
            } else if (sub.can_cancel) {
                openCancelBtn.disabled = false;
                openCancelBtn.removeAttribute("title");
                openCancelBtn.textContent = "CANCEL SUBSCRIPTION";
            } else if (cancelAtEnd) {
                openCancelBtn.disabled = true;
                openCancelBtn.title = "Cancellation at end of billing period is already scheduled.";
                openCancelBtn.textContent = "CANCELLATION SCHEDULED";
            } else if (isBetaOnly) {
                openCancelBtn.disabled = true;
                openCancelBtn.title = "Complimentary Closed Beta PRO access has no recurring billing to cancel.";
                openCancelBtn.textContent = "COMPLIMENTARY BETA (NO BILLING)";
            } else {
                openCancelBtn.disabled = true;
                openCancelBtn.title = "No active paid Razorpay subscription to cancel.";
                openCancelBtn.textContent = "CANCEL SUBSCRIPTION";
            }
        }
    }

    function renderUpgradeQuote(quote) {
        if (!upgradeDisclosureEl) return;
        if (quote && quote.disclosure) {
            upgradeDisclosureEl.textContent = quote.disclosure;
            upgradeDisclosureEl.style.display = "block";
        } else {
            upgradeDisclosureEl.style.display = "none";
        }
    }

    async function dismissNotification(notifId) {
        if (!notifId) return;
        try {
            await CloudCore.apiFetch(`/api/cloud/billing/notifications/${encodeURIComponent(notifId)}/read`, {
                method: "POST",
                body: {}
            });
            await loadBilling();
        } catch (err) {
            showError(err.message || "Unable to dismiss notification.");
        }
    }

    function renderNotifications(notifs, unreadCount) {
        if (!notifSectionEl || !notifListEl) return;
        const items = Array.isArray(notifs) ? notifs : [];
        if (items.length === 0) {
            notifSectionEl.style.display = "none";
            return;
        }
        notifSectionEl.style.display = "block";
        if (notifCountPillEl) {
            notifCountPillEl.textContent = `${Number(unreadCount || 0)} UNREAD`;
        }
        notifListEl.textContent = "";
        const wrap = document.createElement("div");
        wrap.className = "billing-notif-list";
        items.slice(0, 8).forEach((n) => {
            const sev = String(n.severity || "INFO").toLowerCase();
            const row = document.createElement("div");
            row.className = `billing-notif-item sev-${sev}` + (n.is_read ? "" : " unread");

            const content = document.createElement("div");
            content.className = "billing-notif-content";

            const title = document.createElement("div");
            title.className = "billing-notif-title";
            title.textContent = n.title || "BILLING UPDATE";

            const msg = document.createElement("div");
            msg.className = "billing-notif-msg";
            msg.textContent = n.message || "";

            const meta = document.createElement("div");
            meta.className = "billing-notif-meta";
            meta.textContent =
                (n.created_at ? CloudCore.formatLocalDateTime(n.created_at) : "--") +
                (n.is_read ? " · READ" : " · UNREAD");

            content.append(title, msg, meta);

            const actions = document.createElement("div");
            actions.className = "billing-notif-actions";
            if (n.action_url && /^https:\/\/(rzp\.io|api\.razorpay\.com|pages\.razorpay\.com)\//.test(n.action_url)) {
                const extLink = document.createElement("a");
                extLink.className = "pub-btn pub-btn-cyan billing-notif-btn";
                extLink.href = n.action_url;
                extLink.target = "_blank";
                extLink.rel = "noopener noreferrer";
                extLink.textContent = "OPEN RAZORPAY LINK";
                actions.appendChild(extLink);
            }
            if (!n.is_read && n.id) {
                const disBtn = document.createElement("button");
                disBtn.type = "button";
                disBtn.className = "pub-btn billing-notif-btn";
                disBtn.textContent = "DISMISS";
                disBtn.addEventListener("click", () => dismissNotification(n.id));
                actions.appendChild(disBtn);
            }
            row.append(content, actions);
            wrap.appendChild(row);
        });
        notifListEl.appendChild(wrap);
    }

    function openCancelModal() {
        if (!cancelModalEl || !currentEntitlement) return;
        const sub = currentEntitlement.subscription || {};
        if (!sub.can_cancel) return;
        const endFmt = sub.current_period_end
            ? CloudCore.formatLocalDateTime(sub.current_period_end)
            : "End of current paid period";
        const targetPlan = currentEntitlement.beta_grandfathered ? "PRO (Complimentary Closed Beta)" : "FREE";

        const untilEl = document.getElementById("bill-cancel-until");
        const targetEl = document.getElementById("bill-cancel-target");
        const sumEl = document.getElementById("bill-cancel-modal-summary");
        const chkLbl = document.getElementById("bill-cancel-confirm-label");

        if (untilEl) untilEl.textContent = endFmt;
        if (targetEl) targetEl.textContent = targetPlan;
        if (sumEl) {
            sumEl.textContent =
                `You are canceling automatic renewal for your ${currentEntitlement.plan_name} plan. ` +
                `You will keep full paid access until ${endFmt} and will not be billed again.`;
        }
        if (chkLbl) {
            chkLbl.textContent = `I confirm I want to stop auto-renewal and end paid ${currentEntitlement.plan_name} access after ${endFmt}.`;
        }
        if (confirmCancelChk) confirmCancelChk.checked = false;
        if (confirmCancelBtn) confirmCancelBtn.disabled = true;
        cancelModalEl.style.display = "flex";
    }

    function closeCancelModal() {
        if (cancelModalEl) cancelModalEl.style.display = "none";
        if (confirmCancelChk) confirmCancelChk.checked = false;
        if (confirmCancelBtn) confirmCancelBtn.disabled = true;
    }

    async function confirmCancelSubscription() {
        if (lifecycleActionInFlight || !confirmCancelChk || !confirmCancelChk.checked) return;
        lifecycleActionInFlight = true;
        if (confirmCancelBtn) {
            confirmCancelBtn.disabled = true;
            confirmCancelBtn.textContent = "CANCELING...";
        }
        clearError();
        try {
            const res = await CloudCore.apiFetch("/api/cloud/billing/subscription/cancel", {
                method: "POST",
                body: { confirm_cancel: true, reason: "Customer requested end-of-period cancellation" }
            });
            closeCancelModal();
            const untilFmt = res.access_until ? CloudCore.formatLocalDateTime(res.access_until) : "the end of your billing period";
            showPaymentResult(
                "pending",
                "SUBSCRIPTION CANCELLATION SCHEDULED",
                `Auto-renewal is now turned off. Full ${res.plan_code || ""} features remain active until ${untilFmt}, after which your account moves to ${res.downgrade_target_plan_code || "FREE"} with zero data deletion.`
            );
            await loadBilling();
        } catch (err) {
            closeCancelModal();
            showPaymentResult(
                "error",
                "UNABLE TO CANCEL SUBSCRIPTION",
                err.message || "Cancellation request failed. Your subscription state was not changed."
            );
        } finally {
            lifecycleActionInFlight = false;
            if (confirmCancelBtn) confirmCancelBtn.textContent = "CONFIRM CANCEL AT PERIOD END";
            if (currentEntitlement) renderLifecyclePanel(currentEntitlement);
        }
    }

    async function triggerReconcileSubscription() {
        if (lifecycleActionInFlight) return;
        lifecycleActionInFlight = true;
        if (reconcileBtn) {
            reconcileBtn.disabled = true;
            reconcileBtn.textContent = "SYNCING WITH RAZORPAY...";
        }
        clearError();
        try {
            const res = await CloudCore.apiFetch("/api/cloud/billing/subscription/reconcile", {
                method: "POST",
                body: {}
            });
            const actions = Array.isArray(res.actions_taken) ? res.actions_taken.join(", ") : "synced";
            showPaymentResult(
                "success",
                "BILLING STATUS SYNCHRONIZED",
                `Live Razorpay reconciliation completed (${actions}).`
            );
            await loadBilling();
        } catch (err) {
            showPaymentResult(
                "error",
                "BILLING SYNC FAILED",
                err.message || "Unable to synchronize subscription status with Razorpay."
            );
        } finally {
            lifecycleActionInFlight = false;
            if (reconcileBtn) {
                reconcileBtn.disabled = false;
                reconcileBtn.textContent = "SYNC BILLING STATUS";
            }
            if (currentEntitlement) renderLifecyclePanel(currentEntitlement);
        }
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
        ["TIME", "PLAN / TYPE", "AMOUNT", "STATUS", "VERIFIED", "INVOICE & REFERENCE"].forEach((col) => {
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
            const kindLabel = tx.transaction_kind && tx.transaction_kind !== "INITIAL" ? ` · ${tx.transaction_kind}` : "";
            tdPlan.textContent = `${tx.plan_code || "--"}${kindLabel}${tx.is_test_mode ? " (TEST)" : ""}`;

            const tdAmt = document.createElement("td");
            const amtMain = tx.amount_display || `₹${Math.round(Number(tx.amount_minor || 0) / 100)}`;
            tdAmt.textContent = tx.refunded_amount_display
                ? `${amtMain} (Refunded ${tx.refunded_amount_display})`
                : amtMain;

            const tdStatus = document.createElement("td");
            const badge = document.createElement("span");
            const st = String(tx.status || "PENDING").toUpperCase();
            let badgeCls = "pay-badge-pending";
            if (st === "CAPTURED") badgeCls = "pay-badge-captured";
            else if (st === "FAILED" || st === "DISPUTED") badgeCls = "pay-badge-failed";
            else if (st === "REFUNDED" || st === "PARTIALLY_REFUNDED") badgeCls = "pay-badge-refunded";
            badge.className = `pay-status-badge ${badgeCls}`;
            badge.textContent = st;
            tdStatus.appendChild(badge);
            if (tx.dispute_status && tx.dispute_status !== "NONE") {
                const dTag = document.createElement("span");
                dTag.className = "pay-status-badge pay-badge-subtag";
                dTag.textContent = `DISPUTE: ${tx.dispute_status}`;
                tdStatus.appendChild(dTag);
            }

            const tdVer = document.createElement("td");
            tdVer.textContent =
                tx.signature_verified && tx.provider_status_verified
                    ? "HMAC + API"
                    : (st === "FAILED" ? "NOT ACTIVATED" : "PENDING");

            const tdRef = document.createElement("td");
            if (st === "FAILED" && tx.failure_reason) {
                tdRef.textContent = `${tx.failure_code ? tx.failure_code + ": " : ""}${tx.failure_reason}`;
            } else {
                const refs = [];
                if (tx.provider_invoice_id) refs.push(tx.provider_invoice_id);
                if (tx.provider_payment_id) refs.push(tx.provider_payment_id);
                if (refs.length === 0 && tx.provider_subscription_id) refs.push(tx.provider_subscription_id);
                const refSpan = document.createElement("span");
                refSpan.textContent = refs.length > 0 ? refs.join(" · ") : "--";
                tdRef.appendChild(refSpan);
                if (tx.invoice_short_url && /^https:\/\/(rzp\.io|api\.razorpay\.com|pages\.razorpay\.com)\//.test(tx.invoice_short_url)) {
                    const recLink = document.createElement("a");
                    recLink.className = "billing-receipt-link";
                    recLink.href = tx.invoice_short_url;
                    recLink.target = "_blank";
                    recLink.rel = "noopener noreferrer";
                    recLink.textContent = "INVOICE";
                    tdRef.appendChild(recLink);
                }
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

    function renderRefundsAndDisputes(refunds, disputes) {
        if (!refundsDisputesSectionEl || !refundsDisputesBodyEl) return;
        const rList = Array.isArray(refunds) ? refunds : [];
        const dList = Array.isArray(disputes) ? disputes : [];
        if (rList.length === 0 && dList.length === 0) {
            refundsDisputesSectionEl.style.display = "none";
            return;
        }
        refundsDisputesSectionEl.style.display = "block";
        refundsDisputesBodyEl.textContent = "";

        const makeLedgerTable = (heading, columns, rows) => {
            const sub = document.createElement("div");
            sub.style.marginBottom = "1rem";
            const h = document.createElement("div");
            h.className = "analysis-section-lbl";
            h.textContent = heading;
            sub.appendChild(h);
            const wrap = document.createElement("div");
            wrap.className = "table-scroll";
            const tbl = document.createElement("table");
            tbl.className = "proc-table cloud-data-table";
            const thead = document.createElement("thead");
            const hr = document.createElement("tr");
            columns.forEach((col) => {
                const th = document.createElement("th");
                th.textContent = col;
                hr.appendChild(th);
            });
            thead.appendChild(hr);
            tbl.appendChild(thead);
            const tbody = document.createElement("tbody");
            rows.forEach((cells) => {
                const tr = document.createElement("tr");
                cells.forEach((val) => {
                    const td = document.createElement("td");
                    td.textContent = val;
                    tr.appendChild(td);
                });
                tbody.appendChild(tr);
            });
            tbl.appendChild(tbody);
            wrap.appendChild(tbl);
            sub.appendChild(wrap);
            return sub;
        };

        if (rList.length > 0) {
            refundsDisputesBodyEl.appendChild(
                makeLedgerTable(
                    "REFUND RECORDS",
                    ["TIME", "REFUND ID", "PAYMENT ID", "AMOUNT", "STATUS", "MODE / DETAILS"],
                    rList.map((r) => [
                        r.created_at ? CloudCore.formatLocalDateTime(r.created_at) : "--",
                        r.provider_refund_id || "--",
                        r.provider_payment_id || "--",
                        r.amount_display || "--",
                        r.status || "PENDING",
                        [r.is_test_mode ? "TEST" : "LIVE", r.acquirer_arn ? `ARN ${r.acquirer_arn}` : "", r.failure_reason]
                            .filter(Boolean)
                            .join(" · ")
                    ])
                )
            );
        }
        if (dList.length > 0) {
            refundsDisputesBodyEl.appendChild(
                makeLedgerTable(
                    "DISPUTE / CHARGEBACK RECORDS",
                    ["TIME", "DISPUTE ID", "PAYMENT ID", "AMOUNT", "STATUS", "PHASE / REASON"],
                    dList.map((d) => [
                        d.created_at ? CloudCore.formatLocalDateTime(d.created_at) : "--",
                        d.provider_dispute_id || "--",
                        d.provider_payment_id || "--",
                        d.amount_display || "--",
                        d.status || "OPEN",
                        [d.phase, d.reason_code].filter(Boolean).join(" · ") || "--"
                    ])
                )
            );
        }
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
        if (!["PRO", "BUSINESS"].includes(plan) || checkoutInFlight || emergencyKillSwitchActive) return;
        if (currentPaymentMode !== "test" && currentPaymentMode !== "live") {
            showPaymentResult("error", "PAYMENTS UNAVAILABLE", "Checkout is currently disabled.");
            return;
        }
        const isLiveMode = currentPaymentMode === "live";
        const expectedPrefix = isLiveMode ? "rzp_live_" : "rzp_test_";
        const modeTitle = isLiveMode ? "RAZORPAY CHECKOUT" : "RAZORPAY TEST CHECKOUT";
        checkoutInFlight = true;
        clearError();
        syncCheckoutButtonsState();
        showPaymentResult(
            "pending",
            `INITIALIZING ${modeTitle} (${plan})...`,
            isLiveMode
                ? "Creating server-side subscription. Do not refresh the page."
                : "Creating server-side test subscription. Do not refresh the page."
        );

        try {
            const checkout = await CloudCore.apiFetch("/api/cloud/billing/checkout/create", {
                method: "POST",
                body: { plan_code: plan }
            });

            if (!checkout || !checkout.key_id || !String(checkout.key_id).startsWith(expectedPrefix)) {
                throw new Error(
                    isLiveMode
                        ? "Server did not return a valid Razorpay live-mode key (rzp_live_*). Checkout aborted."
                        : "Server did not return a valid Razorpay test-mode key (rzp_test_*). Checkout aborted."
                );
            }
            if (
                !/^sub_[A-Za-z0-9]{6,64}$/.test(String(checkout.subscription_id || "")) ||
                (checkout.billing_mode != null && checkout.billing_mode !== (isLiveMode ? "live" : "test")) ||
                (checkout.is_test_mode != null && checkout.is_test_mode !== !isLiveMode)
            ) {
                throw new Error("Server returned an invalid or mismatched checkout session.");
            }
            if (typeof window.Razorpay !== "function") {
                throw new Error("Razorpay Checkout script failed to load. Check network access to checkout.razorpay.com.");
            }

            let verificationStarted = false;
            let checkoutClosed = false;
            const rzpOptions = {
                key: checkout.key_id,
                subscription_id: checkout.subscription_id,
                name: isLiveMode ? "Digital Black Box" : "Digital Black Box (Test Mode)",
                description:
                    checkout.description ||
                    (isLiveMode ? `${plan} Monthly Subscription` : `${plan} Subscription (Test Mode)`),
                prefill: checkout.prefill || {},
                notes: { plan_code: plan, mode: isLiveMode ? "live" : "test_mode" },
                theme: { color: "#00d2ff" },
                modal: {
                    ondismiss: () => {
                        if (checkoutClosed || verificationStarted) return;
                        checkoutClosed = true;
                        checkoutInFlight = false;
                        syncCheckoutButtonsState();
                        showPaymentResult(
                            "pending",
                            isLiveMode ? "CHECKOUT CLOSED" : "TEST CHECKOUT CLOSED",
                            "Payment status may still be pending. Check your billing status before retrying."
                        );
                    }
                },
                handler: async (rzpResponse) => {
                    if (checkoutClosed || verificationStarted) return;
                    verificationStarted = true;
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
                        if (
                            !verified || verified.verified !== true ||
                            verified.payment_status !== "CAPTURED" ||
                            verified.plan_code !== plan ||
                            verified.subscription_status !== "ACTIVE" ||
                            verified.already_processed !== false ||
                            verified.provider_subscription_id !== checkout.subscription_id ||
                            verified.provider_payment_id !== rzpResponse.razorpay_payment_id ||
                            (verified.is_test_mode != null && verified.is_test_mode !== !isLiveMode) ||
                            (verified.billing_mode != null && verified.billing_mode !== (isLiveMode ? "live" : "test"))
                        ) {
                            showPaymentResult(
                                "pending",
                                "CHECK PAYMENT STATUS",
                                "A new plan activation is not confirmed by this response. Sync billing status before retrying."
                            );
                        } else {
                            const invPart = verified.provider_invoice_id
                                ? ` · Invoice ID: ${verified.provider_invoice_id}`
                                : "";
                            showPaymentResult(
                                "success",
                                isLiveMode
                                    ? `PAYMENT VERIFIED — ${verified.plan_code} PLAN ACTIVATED`
                                    : `PAYMENT VERIFIED — ${verified.plan_code} PLAN ACTIVATED (TEST MODE)`,
                                `Payment ID: ${verified.provider_payment_id}${invPart} · Subscription ID: ${verified.provider_subscription_id} · Status: ${verified.subscription_status}.`
                            );
                        }
                        await loadBilling();
                    } catch (verErr) {
                        showPaymentResult(
                            "pending",
                            "PAYMENT VERIFICATION NOT CONFIRMED",
                            `${verErr.message || "Unable to verify payment."} Check billing status before retrying; a payment may still be processing.`
                        );
                        await loadBilling();
                    } finally {
                        checkoutClosed = true;
                        checkoutInFlight = false;
                        syncCheckoutButtonsState();
                    }
                }
            };

            const rzp = new window.Razorpay(rzpOptions);
            const reportedFailureKeys = new Set();
            rzp.on("payment.failed", async (failResp) => {
                if (checkoutClosed || verificationStarted) return;
                const errObj = (failResp && failResp.error) || {};
                const metaObj = errObj.metadata || {};
                const failedPayId = String(metaObj.payment_id || "").trim();
                const code = String(errObj.code || "CHECKOUT_PAYMENT_FAILED");
                const desc = String(errObj.description || "Checkout reported a payment issue.");
                const dedupKey = `${checkout.subscription_id || ""}|${failedPayId || code}`;
                if (reportedFailureKeys.has(dedupKey)) return;
                reportedFailureKeys.add(dedupKey);

                showPaymentResult(
                    "pending",
                    "PAYMENT ISSUE REPORTED",
                    `${desc} Awaiting authoritative payment status. Check billing status before retrying.`
                );
                try {
                    const report = await CloudCore.apiFetch("/api/cloud/billing/checkout/failure", {
                        method: "POST",
                        body: {
                            razorpay_subscription_id: checkout.subscription_id,
                            razorpay_payment_id: failedPayId,
                            error_code: code,
                            error_description: desc
                        }
                    });
                    if (checkoutClosed || verificationStarted) return;
                    if (report?.verification_pending === true && report.recorded === false) {
                        showPaymentResult(
                            "pending",
                            "PAYMENT STATUS PENDING",
                            "Checkout failure report received. Final payment status requires provider verification."
                        );
                    }
                } catch (_) {
                    // A client callback or report failure cannot establish ledger status.
                }
                if (checkoutClosed || verificationStarted) return;
                // Keep the checkout locked until the modal closes or verification completes.
                await loadBilling();
            });
            rzp.open();
        } catch (err) {
            checkoutInFlight = false;
            syncCheckoutButtonsState();
            showPaymentResult(
                "error",
                isLiveMode ? "UNABLE TO START CHECKOUT" : "UNABLE TO START TEST CHECKOUT",
                err.message || "Checkout initialization failed. Your current subscription was not modified."
            );
        }
    }

    async function loadBilling() {
        clearError();
        try {
            const data = await CloudCore.apiFetch("/api/cloud/billing");
            const reportedMode = String(data.payment_mode || "").toLowerCase();
            currentPaymentMode = ["test", "live"].includes(reportedMode) ? reportedMode : "disabled";
            emergencyKillSwitchActive = !!data.emergency_checkout_kill_switch;
            renderEntitlement(data.entitlement, data.capacity_estimate);
            renderUpgradeQuote(data.upgrade_quote || null);
            renderNotifications(data.notifications || [], data.unread_notification_count || 0);
            renderPaymentTransactions(data.payment_transactions || []);
            renderAuditLogs(data.audit_logs || []);
            renderRefundsAndDisputes(data.payment_refunds || [], data.payment_disputes || []);
        } catch (err) {
            currentPaymentMode = "disabled";
            syncCheckoutButtonsState();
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
        refundsDisputesSectionEl = document.getElementById("bill-refunds-disputes-section");
        refundsDisputesBodyEl = document.getElementById("bill-refunds-disputes-body");
        paymentResultEl = document.getElementById("bill-payment-result");
        betaNoteEl = document.getElementById("bill-beta-protection-note");
        notifSectionEl = document.getElementById("bill-notifications-section");
        notifListEl = document.getElementById("bill-notifications-list");
        notifCountPillEl = document.getElementById("bill-notif-count-pill");
        upgradeDisclosureEl = document.getElementById("bill-upgrade-disclosure");
        openCancelBtn = document.getElementById("btn-open-cancel-modal");
        reconcileBtn = document.getElementById("btn-reconcile-billing");
        cancelModalEl = document.getElementById("bill-cancel-modal");
        confirmCancelChk = document.getElementById("chk-confirm-cancel");
        confirmCancelBtn = document.getElementById("btn-confirm-cancel-sub");

        const chkSec = document.getElementById("bill-checkout-section");
        if (chkSec) {
            currentPaymentMode = (chkSec.getAttribute("data-payment-mode") || "disabled").toLowerCase();
            emergencyKillSwitchActive = chkSec.getAttribute("data-emergency-kill-switch") === "true";
        }

        const closeCancelBtn = document.getElementById("btn-close-cancel-modal");
        const keepSubBtn = document.getElementById("btn-keep-subscription");
        if (openCancelBtn) openCancelBtn.addEventListener("click", openCancelModal);
        if (closeCancelBtn) closeCancelBtn.addEventListener("click", closeCancelModal);
        if (keepSubBtn) keepSubBtn.addEventListener("click", closeCancelModal);
        if (confirmCancelChk && confirmCancelBtn) {
            confirmCancelChk.addEventListener("change", () => {
                confirmCancelBtn.disabled = !confirmCancelChk.checked || lifecycleActionInFlight;
            });
        }
        if (confirmCancelBtn) {
            confirmCancelBtn.addEventListener("click", confirmCancelSubscription);
        }
        if (reconcileBtn) {
            reconcileBtn.addEventListener("click", triggerReconcileSubscription);
        }
        if (cancelModalEl) {
            cancelModalEl.addEventListener("click", (evt) => {
                if (evt.target === cancelModalEl) closeCancelModal();
            });
        }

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
