-- =============================================================================
-- DIGITAL BLACK BOX — PHASE 6C INCREMENTAL MIGRATION:
-- CLOSE ABANDONED CHECKOUT TRANSACTIONS ON CANCELLATION WEBHOOKS
-- Target: Supabase PostgreSQL 15+ (single-transaction safe incremental upgrade).
--
-- ROOT CAUSE FIXED:
--   When a user (including a `BETA_GRANDFATHERED` complimentary PRO user, FREE
--   user, or active PRO user) initiated a Razorpay checkout (creating a
--   `payment_transactions` row with `status = 'CREATED'`), abandoned checkout
--   before payment capture, and the Razorpay subscription was subsequently
--   cancelled (`subscription.cancelled` / `subscription.completed`),
--   `process_razorpay_webhook_event` fell into the `ELSE` branch
--   ("Cancellation did not match active subscription") without transitioning
--   the abandoned `payment_transactions` row from `CREATED`/`PENDING`/`AUTHENTICATED`
--   to `CANCELED`. That left stale `CREATED` rows in `payment_transactions` even
--   after Razorpay confirmed cancellation.
--
-- SCOPE (STRICTLY MINIMAL — ZERO PRIOR MIGRATIONS MODIFIED):
--   Replaces ONLY `public.process_razorpay_webhook_event(...)` in-place with
--   the exact 18-parameter signature while preserving 100% of migration
--   `202612120006` notification deduplication and stale-event protections:
--     * Transitions open `payment_transactions` rows (`CREATED`, `PENDING`,
--       `AUTHENTICATED`) matching `(owner_id, provider_subscription_id)` to
--       `CANCELED` on `subscription.cancelled` / `subscription.completed`.
--     * NEVER modifies `CAPTURED`, `FAILED`, or `REFUNDED` payment history.
--     * NEVER modifies `user_subscriptions` for non-active/abandoned checkouts
--       (preserving complimentary `BETA_GRANDFATHERED` PRO, active PRO/BUSINESS,
--       and FREE accounts 100% untouched).
--     * Logs an immutable `ABANDONED_CHECKOUT_CANCELED` audit entry when an
--       abandoned non-active checkout is closed (zero duplicate logs on replay).
--
-- PRESERVATION GUARANTEES:
--   * Zero table, column, index, trigger, RLS policy, or data deletions.
--   * Re-asserts least-privilege `service_role`-only EXECUTE grant.
--
-- DO NOT EXECUTE AGAINST PRODUCTION SUPABASE WITHOUT EXPLICIT OPERATOR APPROVAL.
-- =============================================================================

CREATE OR REPLACE FUNCTION public.process_razorpay_webhook_event(
    p_provider_event_id TEXT,
    p_event_type TEXT,
    p_payload_sha256 TEXT,
    p_event_created_at TIMESTAMPTZ DEFAULT NULL,
    p_owner_id UUID DEFAULT NULL,
    p_plan_code TEXT DEFAULT NULL,
    p_provider_plan_id TEXT DEFAULT NULL,
    p_provider_subscription_id TEXT DEFAULT NULL,
    p_provider_invoice_id TEXT DEFAULT NULL,
    p_provider_payment_id TEXT DEFAULT NULL,
    p_amount_minor INTEGER DEFAULT 0,
    p_currency_code TEXT DEFAULT 'INR',
    p_provider_status_verified BOOLEAN DEFAULT FALSE,
    p_current_period_start TIMESTAMPTZ DEFAULT NULL,
    p_current_period_end TIMESTAMPTZ DEFAULT NULL,
    p_failure_code TEXT DEFAULT '',
    p_failure_reason TEXT DEFAULT '',
    p_metadata JSONB DEFAULT '{}'::jsonb
)
RETURNS TABLE (
    webhook_event_id UUID,
    was_duplicate BOOLEAN,
    processing_status TEXT,
    processing_note TEXT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
#variable_conflict use_column
DECLARE
    v_env_name TEXT := 'production';
    v_allow_test BOOLEAN := FALSE;
    v_event_uuid UUID := NULL;
    v_existing_proc_status TEXT := NULL;
    v_clean_event_id TEXT := pg_catalog.btrim(COALESCE(p_provider_event_id, ''));
    v_clean_event_type TEXT := pg_catalog.lower(pg_catalog.btrim(COALESCE(p_event_type, '')));
    v_clean_plan_id TEXT := NULLIF(pg_catalog.btrim(COALESCE(p_provider_plan_id, '')), '');
    v_clean_sub TEXT := NULLIF(pg_catalog.btrim(COALESCE(p_provider_subscription_id, '')), '');
    v_clean_inv TEXT := NULLIF(pg_catalog.btrim(COALESCE(p_provider_invoice_id, '')), '');
    v_clean_pay TEXT := NULLIF(pg_catalog.btrim(COALESCE(p_provider_payment_id, '')), '');
    v_owner UUID := p_owner_id;
    v_plan TEXT := NULLIF(pg_catalog.upper(pg_catalog.btrim(COALESCE(p_plan_code, ''))), '');
    v_tx_owner UUID := NULL;
    v_tx_plan TEXT := NULL;
    v_fail_tx_id UUID := NULL;
    v_sub_found BOOLEAN := FALSE;
    v_sub_plan_code TEXT := NULL;
    v_sub_status TEXT := NULL;
    v_sub_beta BOOLEAN := FALSE;
    v_sub_provider TEXT := NULL;
    v_sub_ext_id TEXT := NULL;
    v_sub_prov_status TEXT := 'NONE';
    v_sub_period_end TIMESTAMPTZ := NULL;
    v_sub_last_ev TIMESTAMPTZ := NULL;
    v_sub_superseded TEXT := NULL;
    v_now TIMESTAMPTZ := pg_catalog.now();
    v_eff_ev_at TIMESTAMPTZ := COALESCE(p_event_created_at, v_now);
    v_status TEXT := 'PROCESSED';
    v_note TEXT := 'Processed successfully';
    v_meta_next_billing TIMESTAMPTZ := NULL;
    v_meta_prov_status TEXT := 'ACTIVE';
    v_meta_short_url TEXT := NULL;
    v_safe_retry_url TEXT := NULL;
    v_target_prov_status TEXT := 'PENDING';
    v_eff_period_end TIMESTAMPTZ := NULL;
    v_is_stale_failure BOOLEAN := FALSE;
    v_is_stale_cancel BOOLEAN := FALSE;
    v_closed_abandoned_tx INTEGER := 0;
BEGIN
    -- 1. Hard database-level production guard
    SELECT brc.environment_name, brc.allow_test_mode_activation
    INTO v_env_name, v_allow_test
    FROM public.billing_runtime_config AS brc
    WHERE brc.id = TRUE;

    IF NOT FOUND OR NOT COALESCE(v_allow_test, FALSE) OR v_env_name = 'production' THEN
        RAISE EXCEPTION 'TEST_PAYMENTS_BLOCKED_IN_PRODUCTION' USING ERRCODE = '42501';
    END IF;

    IF pg_catalog.char_length(v_clean_event_id) < 6 THEN
        RAISE EXCEPTION 'INVALID_WEBHOOK_EVENT_ID' USING ERRCODE = '22023';
    END IF;

    -- Extract optional lifecycle metadata safely
    IF p_metadata IS NOT NULL THEN
        IF NULLIF(pg_catalog.btrim(COALESCE(p_metadata->>'next_billing_at', '')), '') IS NOT NULL THEN
            BEGIN
                v_meta_next_billing := (p_metadata->>'next_billing_at')::TIMESTAMPTZ;
            EXCEPTION WHEN OTHERS THEN
                v_meta_next_billing := NULL;
            END;
        END IF;
        v_meta_prov_status := COALESCE(NULLIF(pg_catalog.upper(pg_catalog.btrim(COALESCE(p_metadata->>'provider_status', ''))), ''), 'ACTIVE');
        v_meta_short_url := NULLIF(pg_catalog.btrim(COALESCE(p_metadata->>'invoice_short_url', p_metadata->>'short_url', '')), '');
        v_safe_retry_url := public.sanitize_razorpay_hosted_url(v_meta_short_url);
    END IF;

    -- 2. Atomic duplicate-event lock (permits retry ONLY if prior attempt recorded FAILED)
    INSERT INTO public.billing_webhook_events (
        provider,
        provider_event_id,
        event_type,
        event_created_at,
        owner_id,
        provider_subscription_id,
        provider_invoice_id,
        provider_payment_id,
        signature_verified,
        processing_status,
        processing_note,
        payload_sha256
    )
    VALUES (
        'RAZORPAY',
        v_clean_event_id,
        v_clean_event_type,
        p_event_created_at,
        v_owner,
        v_clean_sub,
        v_clean_inv,
        v_clean_pay,
        TRUE,
        'RECEIVED',
        '',
        p_payload_sha256
    )
    ON CONFLICT (provider_event_id) DO NOTHING
    RETURNING id INTO v_event_uuid;

    IF v_event_uuid IS NULL THEN
        SELECT bwe.id, bwe.processing_status
        INTO v_event_uuid, v_existing_proc_status
        FROM public.billing_webhook_events AS bwe
        WHERE bwe.provider_event_id = v_clean_event_id
        FOR UPDATE;

        IF v_existing_proc_status <> 'FAILED' THEN
            RETURN QUERY SELECT v_event_uuid, TRUE, 'IGNORED'::TEXT, 'Duplicate webhook event ignored'::TEXT;
            RETURN;
        END IF;
        UPDATE public.billing_webhook_events AS bwe
        SET processing_status = 'RECEIVED',
            processing_note = 'Retrying previously failed webhook delivery'
        WHERE bwe.id = v_event_uuid;
    END IF;

    -- 3. Authoritative server-side owner & plan resolution (server DB binding takes precedence)
    IF v_clean_sub IS NULL AND v_clean_pay IS NOT NULL THEN
        SELECT pt.owner_id, pt.plan_code, pt.provider_subscription_id
        INTO v_tx_owner, v_tx_plan, v_clean_sub
        FROM public.payment_transactions AS pt
        WHERE pt.provider_payment_id = v_clean_pay
        LIMIT 1;
        IF FOUND THEN
            v_owner := v_tx_owner;
            IF v_tx_plan IN ('PRO', 'BUSINESS') THEN
                v_plan := v_tx_plan;
            END IF;
        END IF;
    END IF;

    IF v_clean_sub IS NOT NULL THEN
        SELECT pt.owner_id, pt.plan_code
        INTO v_tx_owner, v_tx_plan
        FROM public.payment_transactions AS pt
        WHERE pt.provider_subscription_id = v_clean_sub
        ORDER BY pt.created_at DESC
        LIMIT 1;

        IF FOUND THEN
            v_owner := v_tx_owner;
            IF v_tx_plan IN ('PRO', 'BUSINESS') THEN
                v_plan := v_tx_plan;
            END IF;
        ELSE
            SELECT us.owner_id, us.plan_code
            INTO v_tx_owner, v_tx_plan
            FROM public.user_subscriptions AS us
            WHERE us.external_subscription_id = v_clean_sub
               OR us.superseded_subscription_id = v_clean_sub
            LIMIT 1;
            IF FOUND THEN
                v_owner := v_tx_owner;
                IF v_tx_plan IN ('PRO', 'BUSINESS') THEN
                    v_plan := v_tx_plan;
                END IF;
            END IF;
        END IF;
    END IF;

    IF v_owner IS NULL OR NOT EXISTS (SELECT 1 FROM auth.users AS u WHERE u.id = v_owner) THEN
        v_status := 'IGNORED';
        v_note := 'No matching customer subscription or checkout record found for webhook event';
        UPDATE public.billing_webhook_events AS bwe
        SET processing_status = v_status,
            processing_note = v_note,
            processed_at = v_now
        WHERE bwe.id = v_event_uuid;

        RETURN QUERY SELECT v_event_uuid, FALSE, v_status, v_note;
        RETURN;
    END IF;

    UPDATE public.billing_webhook_events AS bwe
    SET owner_id = v_owner,
        provider_subscription_id = COALESCE(bwe.provider_subscription_id, v_clean_sub)
    WHERE bwe.id = v_event_uuid;

    -- 4. Route verified webhook event types strictly
    IF v_clean_event_type IN ('subscription.authenticated', 'subscription.activated') THEN
        v_status := 'IGNORED';
        v_note := 'Mandate/activation event logged only; awaiting verified captured payment and paid invoice before enabling entitlements';

    ELSIF v_clean_event_type IN ('subscription.charged', 'payment.captured', 'invoice.paid') THEN
        IF COALESCE(p_provider_status_verified, FALSE)
           AND v_plan IN ('PRO', 'BUSINESS')
           AND v_clean_plan_id IS NOT NULL
           AND v_clean_sub IS NOT NULL
           AND v_clean_inv IS NOT NULL
           AND v_clean_pay IS NOT NULL THEN
            PERFORM 1 FROM public.apply_razorpay_verified_charge_v2(
                v_owner,
                v_plan,
                v_clean_plan_id,
                v_clean_sub,
                v_clean_inv,
                v_clean_pay,
                GREATEST(0, COALESCE(p_amount_minor, 0)),
                COALESCE(NULLIF(p_currency_code, ''), 'INR'),
                TRUE,
                TRUE,
                p_current_period_start,
                p_current_period_end,
                v_meta_next_billing,
                v_meta_prov_status,
                v_meta_short_url,
                p_event_created_at,
                'BILLING_WEBHOOK',
                v_clean_event_id,
                COALESCE(p_metadata, '{}'::jsonb) || pg_catalog.jsonb_build_object('webhook_event', v_clean_event_type)
            );
            v_note := 'Verified captured payment & paid invoice confirmed; subscription activated or renewed via webhook';
        ELSE
            v_status := 'IGNORED';
            v_note := 'Charge event lacked verified captured payment, paid invoice, or matching plan; activation withheld';
        END IF;

    ELSIF v_clean_event_type IN ('payment.failed', 'invoice.payment_failed', 'subscription.halted', 'subscription.pending') THEN
        PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_owner::text, 6102));
        SELECT
            us.plan_code,
            us.status,
            us.beta_grandfathered,
            us.billing_provider,
            us.external_subscription_id,
            us.provider_status,
            us.current_period_end,
            us.last_billing_event_at,
            us.superseded_subscription_id
        INTO
            v_sub_plan_code,
            v_sub_status,
            v_sub_beta,
            v_sub_provider,
            v_sub_ext_id,
            v_sub_prov_status,
            v_sub_period_end,
            v_sub_last_ev,
            v_sub_superseded
        FROM public.user_subscriptions AS us
        WHERE us.owner_id = v_owner
        FOR UPDATE;
        v_sub_found := FOUND;

        v_is_stale_failure := (
            v_sub_found
            AND v_sub_last_ev IS NOT NULL
            AND p_event_created_at IS NOT NULL
            AND p_event_created_at < v_sub_last_ev
        );

        SELECT rf.transaction_id
        INTO v_fail_tx_id
        FROM public.record_razorpay_payment_failure(
            v_owner,
            COALESCE(v_plan, 'PRO'),
            v_clean_sub,
            v_clean_inv,
            v_clean_pay,
            GREATEST(0, COALESCE(p_amount_minor, 0)),
            COALESCE(NULLIF(p_currency_code, ''), 'INR'),
            COALESCE(NULLIF(p_failure_code, ''), pg_catalog.upper(v_clean_event_type)),
            COALESCE(NULLIF(p_failure_reason, ''), 'Razorpay reported a failed or halted payment.'),
            'BILLING_WEBHOOK',
            v_clean_event_id,
            COALESCE(p_metadata, '{}'::jsonb) || pg_catalog.jsonb_build_object(
                'webhook_event', v_clean_event_type,
                'suppress_notification', v_is_stale_failure
            )
        ) AS rf;

        -- Backfill v_clean_sub if standalone payment.failed reconciled onto an open checkout row
        IF v_clean_sub IS NULL AND v_fail_tx_id IS NOT NULL THEN
            SELECT pt.provider_subscription_id
            INTO v_clean_sub
            FROM public.payment_transactions AS pt
            WHERE pt.id = v_fail_tx_id;
        END IF;

        IF v_is_stale_failure THEN
            v_status := 'IGNORED';
            v_note := 'Out-of-order stale failure event logged to history only; newer subscription state preserved';
        ELSIF v_sub_found
           AND v_clean_sub IS NOT NULL
           AND v_sub_provider = 'RAZORPAY'
           AND v_sub_ext_id = v_clean_sub THEN
            v_target_prov_status := CASE
                WHEN v_clean_event_type = 'subscription.halted' THEN 'HALTED'
                WHEN v_sub_prov_status = 'HALTED' THEN 'HALTED'
                ELSE 'PENDING'
            END;
            v_eff_period_end := COALESCE(v_sub_period_end, p_current_period_end);

            UPDATE public.user_subscriptions AS us
            SET status = 'PAST_DUE',
                provider_status = v_target_prov_status,
                next_billing_at = CASE WHEN v_target_prov_status = 'HALTED' THEN NULL ELSE COALESCE(v_meta_next_billing, us.next_billing_at) END,
                payment_retry_url = COALESCE(v_safe_retry_url, us.payment_retry_url),
                last_failure_code = pg_catalog.left(COALESCE(NULLIF(p_failure_code, ''), pg_catalog.upper(v_clean_event_type)), 80),
                last_failure_reason = pg_catalog.left(COALESCE(NULLIF(p_failure_reason, ''), 'Recurring payment failed; Razorpay retry handling active.'), 300),
                last_billing_event_at = GREATEST(COALESCE(us.last_billing_event_at, v_eff_ev_at), v_eff_ev_at),
                updated_at = v_now
            WHERE us.owner_id = v_owner;

            IF v_target_prov_status = 'HALTED' AND v_sub_prov_status <> 'HALTED' THEN
                INSERT INTO public.subscription_audit_logs (
                    owner_id, actor_type, actor_id, action,
                    previous_plan_code, new_plan_code, previous_status, new_status, metadata
                )
                VALUES (
                    v_owner, 'BILLING_WEBHOOK', v_clean_event_id, 'SUBSCRIPTION_HALTED',
                    v_sub_plan_code, v_sub_plan_code, v_sub_status, 'PAST_DUE',
                    pg_catalog.jsonb_build_object(
                        'provider_subscription_id', v_clean_sub,
                        'access_preserved_until', v_eff_period_end
                    )
                );
            END IF;

            PERFORM public.emit_billing_notification(
                v_owner,
                CASE
                    WHEN v_target_prov_status = 'HALTED' THEN 'halted:' || v_clean_sub
                    WHEN v_fail_tx_id IS NOT NULL THEN 'retry:tx:' || v_fail_tx_id::text
                    ELSE 'retry:' || v_clean_sub || ':' || COALESCE(v_clean_inv, v_clean_pay, pg_catalog.to_char(v_now AT TIME ZONE 'UTC', 'YYYYMMDD'))
                END,
                CASE WHEN v_target_prov_status = 'HALTED' THEN 'HALTED' ELSE 'RENEWAL_FAILED' END,
                CASE WHEN v_target_prov_status = 'HALTED' THEN 'ERROR' ELSE 'WARNING' END,
                CASE
                    WHEN v_target_prov_status = 'HALTED' THEN 'SUBSCRIPTION HALTED — ACTION REQUIRED'
                    ELSE 'RENEWAL PAYMENT FAILED — AUTOMATIC RETRY ACTIVE'
                END,
                CASE
                    WHEN v_target_prov_status = 'HALTED' THEN 'All automatic renewal retries failed. Already-paid access remains active until your paid period ends; update payment method to restore uninterrupted access.'
                    ELSE 'Your renewal payment failed and Razorpay will automatically retry. Already-paid access stays active through your current billing period.'
                END,
                COALESCE(v_safe_retry_url, '/cloud/billing')
            );

            IF v_eff_period_end IS NULL OR v_eff_period_end <= v_now THEN
                PERFORM 1 FROM public.expire_overdue_subscriptions(v_owner);
                v_note := 'Failed renewal past paid period end; account downgraded cleanly with zero data loss';
            ELSE
                v_note := 'Failed renewal logged (' || v_target_prov_status || '); already-paid access preserved until current_period_end';
            END IF;
        ELSE
            -- Failed upgrade checkout: keyed by canonical `v_fail_tx_id` so concurrent browser + webhook
            -- callbacks NEVER emit duplicate UPGRADE PAYMENT NOT COMPLETED notifications!
            IF v_clean_sub IS NOT NULL AND v_clean_sub <> COALESCE(v_sub_superseded, '') THEN
                PERFORM public.emit_billing_notification(
                    v_owner,
                    CASE
                        WHEN v_fail_tx_id IS NOT NULL THEN 'upgrade_fail:tx:' || v_fail_tx_id::text
                        ELSE 'upgrade_fail:' || COALESCE(v_clean_pay, v_clean_sub)
                    END,
                    'RENEWAL_FAILED',
                    'ERROR',
                    'UPGRADE PAYMENT NOT COMPLETED',
                    'Your attempted upgrade payment failed. Your existing ' || COALESCE(v_sub_plan_code, 'current') || ' subscription and data remain untouched.',
                    '/cloud/billing'
                );
            END IF;
            v_note := 'Failed checkout logged; existing subscription preserved untouched';
        END IF;

    ELSIF v_clean_event_type IN ('subscription.cancelled', 'subscription.completed') THEN
        PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_owner::text, 6102));
        SELECT
            us.plan_code,
            us.status,
            us.beta_grandfathered,
            us.billing_provider,
            us.external_subscription_id,
            us.current_period_end,
            us.last_billing_event_at,
            us.superseded_subscription_id
        INTO
            v_sub_plan_code,
            v_sub_status,
            v_sub_beta,
            v_sub_provider,
            v_sub_ext_id,
            v_sub_period_end,
            v_sub_last_ev,
            v_sub_superseded
        FROM public.user_subscriptions AS us
        WHERE us.owner_id = v_owner
        FOR UPDATE;
        v_sub_found := FOUND;

        v_is_stale_cancel := (
            v_sub_found
            AND v_sub_last_ev IS NOT NULL
            AND p_event_created_at IS NOT NULL
            AND p_event_created_at < v_sub_last_ev
        );

        -- Close any abandoned open checkout rows (`CREATED`, `PENDING`, `AUTHENTICATED`)
        -- matching `v_clean_sub` without ever touching `CAPTURED`/`FAILED`/`REFUNDED` history
        -- or touching active/BETA_GRANDFATHERED subscriptions when `v_clean_sub` is non-active.
        IF v_clean_sub IS NOT NULL AND (v_sub_ext_id IS DISTINCT FROM v_clean_sub OR NOT v_is_stale_cancel) THEN
            UPDATE public.payment_transactions AS pt
            SET status = 'CANCELED',
                failure_code = CASE
                    WHEN pt.failure_code = '' THEN pg_catalog.upper(v_clean_event_type)
                    ELSE pt.failure_code
                END,
                failure_reason = CASE
                    WHEN pt.failure_reason = '' THEN 'Checkout subscription was canceled before payment capture.'
                    ELSE pt.failure_reason
                END,
                metadata = pt.metadata || pg_catalog.jsonb_build_object(
                    'canceled_via_webhook_event', v_clean_event_type,
                    'webhook_event_id', v_clean_event_id,
                    'abandoned_checkout_closed', TRUE
                ),
                updated_at = v_now
            WHERE pt.owner_id = v_owner
              AND pt.provider_subscription_id = v_clean_sub
              AND pt.status IN ('CREATED', 'PENDING', 'AUTHENTICATED');
            GET DIAGNOSTICS v_closed_abandoned_tx = ROW_COUNT;
        END IF;

        IF v_is_stale_cancel THEN
            IF v_clean_sub IS NOT NULL AND v_sub_ext_id IS DISTINCT FROM v_clean_sub AND v_closed_abandoned_tx > 0 THEN
                INSERT INTO public.subscription_audit_logs (
                    owner_id, actor_type, actor_id, action,
                    previous_plan_code, new_plan_code, previous_status, new_status, metadata
                )
                VALUES (
                    v_owner, 'BILLING_WEBHOOK', v_clean_event_id, 'ABANDONED_CHECKOUT_CANCELED',
                    v_sub_plan_code, v_sub_plan_code, v_sub_status, v_sub_status,
                    pg_catalog.jsonb_build_object(
                        'webhook_event', v_clean_event_type,
                        'provider_subscription_id', v_clean_sub,
                        'closed_checkout_rows', v_closed_abandoned_tx
                    )
                );
                v_status := 'PROCESSED';
                v_note := 'Abandoned checkout transaction closed via cancellation webhook; existing subscription preserved untouched';
            ELSE
                v_status := 'IGNORED';
                v_note := 'Out-of-order stale cancellation ignored; newer subscription state preserved';
            END IF;
        ELSIF v_sub_found AND v_clean_sub IS NOT NULL AND v_sub_superseded = v_clean_sub AND COALESCE(v_sub_ext_id, '') <> v_clean_sub THEN
            UPDATE public.user_subscriptions AS us
            SET superseded_cancel_status = 'CANCELED',
                updated_at = v_now
            WHERE us.owner_id = v_owner;
            v_status := 'IGNORED';
            v_note := 'Superseded subscription cancellation confirmed; newer active subscription untouched';
        ELSIF v_sub_found AND (v_clean_sub IS NULL OR v_sub_ext_id = v_clean_sub) THEN
            v_eff_period_end := COALESCE(p_current_period_end, v_sub_period_end);
            v_target_prov_status := CASE WHEN v_clean_event_type = 'subscription.completed' THEN 'COMPLETED' ELSE 'CANCELLED' END;

            IF v_eff_period_end IS NOT NULL AND v_eff_period_end > v_now THEN
                UPDATE public.user_subscriptions AS us
                SET status = 'CANCELED',
                    provider_status = v_target_prov_status,
                    cancel_at_period_end = TRUE,
                    canceled_at = COALESCE(us.canceled_at, v_now),
                    next_billing_at = NULL,
                    payment_retry_url = NULL,
                    downgrade_target_plan_code = CASE WHEN COALESCE(v_sub_beta, FALSE) THEN 'PRO' ELSE 'FREE' END,
                    last_billing_event_at = GREATEST(COALESCE(us.last_billing_event_at, v_eff_ev_at), v_eff_ev_at),
                    updated_at = v_now
                WHERE us.owner_id = v_owner;

                INSERT INTO public.subscription_audit_logs (
                    owner_id, actor_type, actor_id, action,
                    previous_plan_code, new_plan_code, previous_status, new_status, metadata
                )
                VALUES (
                    v_owner, 'BILLING_WEBHOOK', v_clean_event_id, 'SUBSCRIPTION_CANCELED',
                    v_sub_plan_code, v_sub_plan_code, v_sub_status, 'CANCELED',
                    pg_catalog.jsonb_build_object(
                        'webhook_event', v_clean_event_type,
                        'provider_subscription_id', v_clean_sub,
                        'access_preserved_until', v_eff_period_end
                    )
                );

                PERFORM public.emit_billing_notification(
                    v_owner,
                    'canceled:' || COALESCE(v_clean_sub, v_owner::text),
                    'CANCELED',
                    'WARNING',
                    'SUBSCRIPTION CANCELED — ACCESS ACTIVE UNTIL PERIOD END',
                    'Auto-renewal has ended. Your ' || v_sub_plan_code || ' features remain active through your already-paid billing period with zero data deletion.',
                    '/cloud/billing'
                );
                v_note := 'Subscription canceled; already-paid access preserved until current_period_end';
            ELSE
                UPDATE public.user_subscriptions AS us
                SET provider_status = v_target_prov_status,
                    cancel_at_period_end = TRUE,
                    canceled_at = COALESCE(us.canceled_at, v_now),
                    current_period_end = COALESCE(v_eff_period_end, v_now),
                    next_billing_at = NULL,
                    payment_retry_url = NULL,
                    last_billing_event_at = GREATEST(COALESCE(us.last_billing_event_at, v_eff_ev_at), v_eff_ev_at),
                    updated_at = v_now
                WHERE us.owner_id = v_owner;

                PERFORM 1 FROM public.expire_overdue_subscriptions(v_owner);
                v_note := 'Subscription ended at period expiry; downgraded non-destructively (customer data & beta preserved)';
            END IF;
        ELSIF v_closed_abandoned_tx > 0 THEN
            INSERT INTO public.subscription_audit_logs (
                owner_id, actor_type, actor_id, action,
                previous_plan_code, new_plan_code, previous_status, new_status, metadata
            )
            VALUES (
                v_owner, 'BILLING_WEBHOOK', v_clean_event_id, 'ABANDONED_CHECKOUT_CANCELED',
                v_sub_plan_code, v_sub_plan_code, v_sub_status, v_sub_status,
                pg_catalog.jsonb_build_object(
                    'webhook_event', v_clean_event_type,
                    'provider_subscription_id', v_clean_sub,
                    'closed_checkout_rows', v_closed_abandoned_tx
                )
            );
            v_status := 'PROCESSED';
            v_note := 'Abandoned checkout transaction closed via cancellation webhook; existing subscription untouched';
        ELSE
            v_status := 'IGNORED';
            v_note := 'Cancellation did not match active subscription or open checkout';
        END IF;

    ELSIF v_clean_event_type = 'subscription.updated' THEN
        PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_owner::text, 6102));
        UPDATE public.user_subscriptions AS us
        SET next_billing_at = CASE WHEN us.cancel_at_period_end THEN NULL ELSE COALESCE(v_meta_next_billing, us.next_billing_at) END,
            last_reconciled_at = v_now,
            updated_at = v_now
        WHERE us.owner_id = v_owner
          AND v_clean_sub IS NOT NULL
          AND us.external_subscription_id = v_clean_sub;
        v_note := 'Subscription schedule metadata synchronized (no entitlement elevation without verified capture)';

    ELSE
        v_status := 'IGNORED';
        v_note := 'Unhandled Razorpay webhook event type ignored safely';
    END IF;

    UPDATE public.billing_webhook_events AS bwe
    SET processing_status = v_status,
        processing_note = pg_catalog.left(v_note, 300),
        processed_at = v_now
    WHERE bwe.id = v_event_uuid;

    RETURN QUERY SELECT v_event_uuid, FALSE, v_status, v_note;
END;
$$;

-- Re-assert explicit least-privilege `service_role`-only EXECUTE grant
REVOKE ALL ON FUNCTION public.process_razorpay_webhook_event(
    TEXT, TEXT, TEXT, TIMESTAMPTZ, UUID, TEXT, TEXT, TEXT, TEXT, TEXT,
    INTEGER, TEXT, BOOLEAN, TIMESTAMPTZ, TIMESTAMPTZ, TEXT, TEXT, JSONB
) FROM PUBLIC, anon, authenticated, service_role;

GRANT EXECUTE ON FUNCTION public.process_razorpay_webhook_event(
    TEXT, TEXT, TEXT, TIMESTAMPTZ, UUID, TEXT, TEXT, TEXT, TEXT, TEXT,
    INTEGER, TEXT, BOOLEAN, TIMESTAMPTZ, TIMESTAMPTZ, TEXT, TEXT, JSONB
) TO service_role;
