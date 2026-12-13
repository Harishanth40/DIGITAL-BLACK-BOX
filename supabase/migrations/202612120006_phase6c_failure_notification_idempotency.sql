-- =============================================================================
-- DIGITAL BLACK BOX — PHASE 6C INCREMENTAL MIGRATION:
-- PAYMENT FAILURE & UPGRADE FAILURE NOTIFICATION IDEMPOTENCY
-- Target: Supabase PostgreSQL 15+ (single-transaction safe incremental upgrade).
--
-- ROOT CAUSE FIXED:
--   Previously, `process_razorpay_webhook_event` keyed `UPGRADE PAYMENT NOT COMPLETED`
--   notifications by `'upgrade_fail:' || COALESCE(v_clean_pay, v_clean_sub)` and
--   renewal retry notifications by `'retry:' || v_clean_sub || ':' || COALESCE(v_clean_inv, v_clean_pay, date)`.
--   When a single failed payment attempt triggered multiple concurrent callbacks
--   (e.g., browser `record_failure` + `payment.failed` WITH `payment_id` +
--   `invoice.payment_failed` or `subscription.pending` WITHOUT `payment_id`),
--   `record_razorpay_payment_failure` reconciled them onto ONE canonical
--   `payment_transactions.id`, but `process_razorpay_webhook_event` emitted two
--   different `event_key` values (`upgrade_fail:pay_...` and `upgrade_fail:sub_...`),
--   creating duplicate notifications for the same failed attempt.
--
-- SCOPE (STRICTLY MINIMAL — ZERO PRIOR MIGRATIONS MODIFIED):
--   Replaces ONLY two existing functions in-place with identical signatures:
--     1. public.record_razorpay_payment_failure(...)
--     2. public.process_razorpay_webhook_event(...)
--   Both now key failed upgrade notifications by `'upgrade_fail:tx:' || <canonical_tx_id>`
--   and failed renewal retry notifications by `'retry:tx:' || <canonical_tx_id>`,
--   guaranteeing strictly ONE notification, ONE FAILED payment transaction, and
--   ONE PAYMENT_FAILED audit entry per distinct failed payment attempt across
--   all concurrent browser and webhook callback interleavings.
--
-- PRESERVATION GUARANTEES:
--   * Zero table, column, index, trigger, RLS policy, or data modifications.
--   * Preserves all existing accounts, active subscriptions, devices, telemetry,
--     incidents, payment history, and BETA_GRANDFATHERED complimentary PRO access.
--   * Re-asserts least-privilege `service_role`-only EXECUTE grants.
--
-- DO NOT EXECUTE AGAINST PRODUCTION SUPABASE WITHOUT EXPLICIT OPERATOR APPROVAL.
-- =============================================================================

-- 1. Hardened idempotent failed-payment recorder with canonical tx-keyed notification
CREATE OR REPLACE FUNCTION public.record_razorpay_payment_failure(
    p_owner_id UUID,
    p_plan_code TEXT,
    p_provider_subscription_id TEXT DEFAULT NULL,
    p_provider_invoice_id TEXT DEFAULT NULL,
    p_provider_payment_id TEXT DEFAULT NULL,
    p_amount_minor INTEGER DEFAULT 0,
    p_currency_code TEXT DEFAULT 'INR',
    p_failure_code TEXT DEFAULT 'PAYMENT_FAILED',
    p_failure_reason TEXT DEFAULT 'Payment failed or was not completed.',
    p_actor_type TEXT DEFAULT 'SYSTEM',
    p_actor_id TEXT DEFAULT 'billing-checkout',
    p_metadata JSONB DEFAULT '{}'::jsonb
)
RETURNS TABLE (
    transaction_id UUID,
    owner_id UUID,
    payment_status TEXT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
#variable_conflict use_column
DECLARE
    v_env_name TEXT := 'production';
    v_allow_test BOOLEAN := FALSE;
    v_tx_id UUID := NULL;
    v_tx_owner UUID := NULL;
    v_tx_status TEXT := NULL;
    v_tx_sub TEXT := NULL;
    v_sub_plan_code TEXT := NULL;
    v_sub_status TEXT := NULL;
    v_sub_ext_id TEXT := NULL;
    v_sub_superseded TEXT := NULL;
    v_now TIMESTAMPTZ := pg_catalog.now();
    v_clean_sub TEXT := NULLIF(pg_catalog.btrim(COALESCE(p_provider_subscription_id, '')), '');
    v_clean_inv TEXT := NULLIF(pg_catalog.btrim(COALESCE(p_provider_invoice_id, '')), '');
    v_clean_pay TEXT := NULLIF(pg_catalog.btrim(COALESCE(p_provider_payment_id, '')), '');
    v_resolved_sub TEXT := NULL;
    v_safe_plan TEXT := CASE WHEN p_plan_code IN ('FREE', 'PRO', 'BUSINESS') THEN p_plan_code ELSE 'FREE' END;
    v_suppress_notif BOOLEAN := COALESCE((p_metadata->>'suppress_notification')::boolean, FALSE);
BEGIN
    SELECT brc.environment_name, brc.allow_test_mode_activation
    INTO v_env_name, v_allow_test
    FROM public.billing_runtime_config AS brc
    WHERE brc.id = TRUE;

    IF NOT FOUND OR NOT COALESCE(v_allow_test, FALSE) OR v_env_name = 'production' THEN
        RAISE EXCEPTION 'TEST_PAYMENTS_BLOCKED_IN_PRODUCTION' USING ERRCODE = '42501';
    END IF;

    IF NOT EXISTS (SELECT 1 FROM auth.users AS u WHERE u.id = p_owner_id) THEN
        RAISE EXCEPTION 'OWNER_NOT_FOUND' USING ERRCODE = 'P0002';
    END IF;

    IF p_actor_type NOT IN ('SYSTEM', 'ADMIN', 'BILLING_WEBHOOK', 'MIGRATION') THEN
        RAISE EXCEPTION 'INVALID_ACTOR_TYPE' USING ERRCODE = '22023';
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_owner_id::text, 6102));

    -- 1. Deduplicate by exact provider_payment_id first
    IF v_clean_pay IS NOT NULL THEN
        SELECT pt.id, pt.owner_id, pt.status, pt.provider_subscription_id
        INTO v_tx_id, v_tx_owner, v_tx_status, v_tx_sub
        FROM public.payment_transactions AS pt
        WHERE pt.provider_payment_id = v_clean_pay
        FOR UPDATE;
        IF FOUND THEN
            IF v_tx_owner <> p_owner_id THEN
                RAISE EXCEPTION 'PAYMENT_REPLAY_DETECTED' USING ERRCODE = '42501';
            END IF;
            IF v_tx_status = 'CAPTURED' THEN
                RETURN QUERY SELECT v_tx_id, p_owner_id, 'CAPTURED'::TEXT;
                RETURN;
            END IF;
            IF v_tx_status = 'FAILED' THEN
                UPDATE public.payment_transactions AS pt
                SET provider_subscription_id = COALESCE(pt.provider_subscription_id, v_clean_sub),
                    provider_invoice_id = COALESCE(pt.provider_invoice_id, v_clean_inv),
                    metadata = pt.metadata || COALESCE(p_metadata, '{}'::jsonb) || pg_catalog.jsonb_build_object('duplicate_failure_suppressed', TRUE),
                    updated_at = v_now
                WHERE pt.id = v_tx_id;

                IF v_clean_sub IS NOT NULL THEN
                    UPDATE public.payment_transactions AS pt
                    SET status = 'CANCELED',
                        metadata = pt.metadata || pg_catalog.jsonb_build_object(
                            'superseded_by_failed_transaction_id', v_tx_id,
                            'duplicate_failure_suppressed', TRUE
                        ),
                        updated_at = v_now
                    WHERE pt.owner_id = p_owner_id
                      AND pt.provider_subscription_id = v_clean_sub
                      AND pt.provider_payment_id IS NULL
                      AND pt.status IN ('CREATED', 'PENDING')
                      AND pt.id <> v_tx_id;
                END IF;

                -- If subscription_id was just backfilled on a previously sub-less FAILED row,
                -- ensure strictly one canonical tx-keyed upgrade failure notification exists.
                v_resolved_sub := COALESCE(v_tx_sub, v_clean_sub);
                IF NOT v_suppress_notif AND v_resolved_sub IS NOT NULL THEN
                    SELECT us.plan_code, us.external_subscription_id, us.superseded_subscription_id
                    INTO v_sub_plan_code, v_sub_ext_id, v_sub_superseded
                    FROM public.user_subscriptions AS us
                    WHERE us.owner_id = p_owner_id;

                    IF v_resolved_sub <> COALESCE(v_sub_ext_id, '')
                       AND v_resolved_sub <> COALESCE(v_sub_superseded, '') THEN
                        PERFORM public.emit_billing_notification(
                            p_owner_id,
                            'upgrade_fail:tx:' || v_tx_id::text,
                            'RENEWAL_FAILED',
                            'ERROR',
                            'UPGRADE PAYMENT NOT COMPLETED',
                            'Your attempted upgrade payment failed. Your existing ' || COALESCE(v_sub_plan_code, 'current') || ' subscription and data remain untouched.',
                            '/cloud/billing'
                        );
                    END IF;
                END IF;

                RETURN QUERY SELECT v_tx_id, p_owner_id, 'FAILED'::TEXT;
                RETURN;
            END IF;
        END IF;
    END IF;

    -- 2. Bind to open CREATED/PENDING checkout row (exact subscription_id first, or unique owner+plan slot when sub_id omitted)
    IF v_tx_id IS NULL AND v_clean_sub IS NOT NULL THEN
        SELECT pt.id, pt.provider_subscription_id
        INTO v_tx_id, v_tx_sub
        FROM public.payment_transactions AS pt
        WHERE pt.owner_id = p_owner_id
          AND pt.provider_subscription_id = v_clean_sub
          AND pt.provider_payment_id IS NULL
          AND pt.status IN ('CREATED', 'PENDING')
        ORDER BY pt.created_at DESC
        LIMIT 1
        FOR UPDATE;
    ELSIF v_tx_id IS NULL AND v_clean_sub IS NULL AND v_clean_pay IS NOT NULL THEN
        SELECT pt.id, pt.provider_subscription_id
        INTO v_tx_id, v_tx_sub
        FROM public.payment_transactions AS pt
        WHERE pt.owner_id = p_owner_id
          AND pt.plan_code = v_safe_plan
          AND pt.provider_payment_id IS NULL
          AND pt.status IN ('CREATED', 'PENDING')
          AND pt.created_at >= v_now - INTERVAL '15 minutes'
        ORDER BY pt.created_at DESC
        LIMIT 1
        FOR UPDATE;
    END IF;

    -- 3. Reconcile concurrent browser/webhook failure callbacks where one omitted payment_id or subscription_id
    IF v_tx_id IS NULL AND v_clean_sub IS NOT NULL THEN
        IF v_clean_pay IS NOT NULL THEN
            SELECT pt.id INTO v_tx_id
            FROM public.payment_transactions AS pt
            WHERE pt.owner_id = p_owner_id
              AND pt.provider_subscription_id = v_clean_sub
              AND pt.provider_payment_id IS NULL
              AND pt.status = 'FAILED'
              AND pt.updated_at >= v_now - INTERVAL '15 minutes'
            ORDER BY pt.updated_at DESC
            LIMIT 1
            FOR UPDATE;
            IF FOUND THEN
                UPDATE public.payment_transactions AS pt
                SET provider_payment_id = v_clean_pay,
                    provider_invoice_id = COALESCE(pt.provider_invoice_id, v_clean_inv),
                    failure_code = COALESCE(NULLIF(pt.failure_code, ''), pg_catalog.left(COALESCE(p_failure_code, 'PAYMENT_FAILED'), 80)),
                    failure_reason = COALESCE(NULLIF(pt.failure_reason, ''), pg_catalog.left(COALESCE(p_failure_reason, 'Payment failed.'), 300)),
                    metadata = pt.metadata || COALESCE(p_metadata, '{}'::jsonb) || pg_catalog.jsonb_build_object('duplicate_failure_suppressed', TRUE),
                    updated_at = v_now
                WHERE pt.id = v_tx_id;
                RETURN QUERY SELECT v_tx_id, p_owner_id, 'FAILED'::TEXT;
                RETURN;
            END IF;
        ELSE
            SELECT pt.id INTO v_tx_id
            FROM public.payment_transactions AS pt
            WHERE pt.owner_id = p_owner_id
              AND pt.provider_subscription_id = v_clean_sub
              AND pt.status = 'FAILED'
              AND pt.updated_at >= v_now - INTERVAL '15 minutes'
            ORDER BY pt.updated_at DESC
            LIMIT 1
            FOR UPDATE;
            IF FOUND THEN
                UPDATE public.payment_transactions AS pt
                SET provider_invoice_id = COALESCE(pt.provider_invoice_id, v_clean_inv),
                    metadata = pt.metadata || COALESCE(p_metadata, '{}'::jsonb) || pg_catalog.jsonb_build_object('duplicate_failure_suppressed', TRUE),
                    updated_at = v_now
                WHERE pt.id = v_tx_id;
                RETURN QUERY SELECT v_tx_id, p_owner_id, 'FAILED'::TEXT;
                RETURN;
            END IF;
        END IF;
    ELSIF v_tx_id IS NULL AND v_clean_sub IS NULL AND v_clean_pay IS NOT NULL THEN
        SELECT pt.id INTO v_tx_id
        FROM public.payment_transactions AS pt
        WHERE pt.owner_id = p_owner_id
          AND pt.plan_code = v_safe_plan
          AND pt.provider_payment_id IS NULL
          AND pt.status = 'FAILED'
          AND pt.updated_at >= v_now - INTERVAL '15 minutes'
        ORDER BY pt.updated_at DESC
        LIMIT 1
        FOR UPDATE;
        IF FOUND THEN
            UPDATE public.payment_transactions AS pt
            SET provider_payment_id = v_clean_pay,
                provider_invoice_id = COALESCE(pt.provider_invoice_id, v_clean_inv),
                failure_code = COALESCE(NULLIF(pt.failure_code, ''), pg_catalog.left(COALESCE(p_failure_code, 'PAYMENT_FAILED'), 80)),
                failure_reason = COALESCE(NULLIF(pt.failure_reason, ''), pg_catalog.left(COALESCE(p_failure_reason, 'Payment failed.'), 300)),
                metadata = pt.metadata || COALESCE(p_metadata, '{}'::jsonb) || pg_catalog.jsonb_build_object('duplicate_failure_suppressed', TRUE),
                updated_at = v_now
            WHERE pt.id = v_tx_id;
            RETURN QUERY SELECT v_tx_id, p_owner_id, 'FAILED'::TEXT;
            RETURN;
        END IF;
    END IF;

    v_resolved_sub := COALESCE(v_clean_sub, v_tx_sub);

    IF v_tx_id IS NOT NULL THEN
        UPDATE public.payment_transactions AS pt
        SET provider_subscription_id = COALESCE(pt.provider_subscription_id, v_clean_sub),
            provider_payment_id = COALESCE(v_clean_pay, pt.provider_payment_id),
            provider_invoice_id = COALESCE(v_clean_inv, pt.provider_invoice_id),
            status = CASE WHEN pt.status = 'CAPTURED' THEN 'CAPTURED' ELSE 'FAILED' END,
            failure_code = CASE WHEN pt.status = 'CAPTURED' THEN pt.failure_code ELSE pg_catalog.left(COALESCE(p_failure_code, 'PAYMENT_FAILED'), 80) END,
            failure_reason = CASE WHEN pt.status = 'CAPTURED' THEN pt.failure_reason ELSE pg_catalog.left(COALESCE(p_failure_reason, 'Payment failed.'), 300) END,
            metadata = pt.metadata || COALESCE(p_metadata, '{}'::jsonb),
            updated_at = v_now
        WHERE pt.id = v_tx_id;
    ELSE
        INSERT INTO public.payment_transactions (
            owner_id,
            plan_code,
            billing_provider,
            is_test_mode,
            provider_subscription_id,
            provider_invoice_id,
            provider_payment_id,
            amount_minor,
            currency_code,
            status,
            signature_verified,
            provider_status_verified,
            failure_code,
            failure_reason,
            metadata
        )
        VALUES (
            p_owner_id,
            v_safe_plan,
            'RAZORPAY',
            TRUE,
            v_resolved_sub,
            v_clean_inv,
            v_clean_pay,
            GREATEST(0, COALESCE(p_amount_minor, 0)),
            'INR',
            'FAILED',
            FALSE,
            FALSE,
            pg_catalog.left(COALESCE(p_failure_code, 'PAYMENT_FAILED'), 80),
            pg_catalog.left(COALESCE(p_failure_reason, 'Payment failed or was not completed.'), 300),
            COALESCE(p_metadata, '{}'::jsonb)
        )
        RETURNING id INTO v_tx_id;
    END IF;

    SELECT us.plan_code, us.status, us.external_subscription_id, us.superseded_subscription_id
    INTO v_sub_plan_code, v_sub_status, v_sub_ext_id, v_sub_superseded
    FROM public.user_subscriptions AS us
    WHERE us.owner_id = p_owner_id;

    INSERT INTO public.subscription_audit_logs (
        owner_id, actor_type, actor_id, action,
        previous_plan_code, new_plan_code, previous_status, new_status, metadata
    )
    VALUES (
        p_owner_id,
        p_actor_type,
        pg_catalog.left(COALESCE(p_actor_id, 'billing-checkout'), 128),
        'PAYMENT_FAILED',
        v_sub_plan_code,
        v_sub_plan_code,
        v_sub_status,
        v_sub_status,
        pg_catalog.jsonb_build_object(
            'provider', 'RAZORPAY',
            'test_mode', TRUE,
            'attempted_plan_code', v_safe_plan,
            'transaction_id', v_tx_id,
            'provider_subscription_id', v_resolved_sub,
            'provider_invoice_id', v_clean_inv,
            'provider_payment_id', v_clean_pay,
            'failure_code', pg_catalog.left(COALESCE(p_failure_code, 'PAYMENT_FAILED'), 80)
        )
    );

    -- Emit strictly ONE upgrade/checkout failure notification per canonical `payment_transactions.id`
    -- so concurrent browser + webhook callbacks for the same failed attempt NEVER duplicate!
    IF NOT v_suppress_notif
       AND v_tx_id IS NOT NULL
       AND v_resolved_sub IS NOT NULL
       AND v_resolved_sub <> COALESCE(v_sub_ext_id, '')
       AND v_resolved_sub <> COALESCE(v_sub_superseded, '') THEN
        PERFORM public.emit_billing_notification(
            p_owner_id,
            'upgrade_fail:tx:' || v_tx_id::text,
            'RENEWAL_FAILED',
            'ERROR',
            'UPGRADE PAYMENT NOT COMPLETED',
            'Your attempted upgrade payment failed. Your existing ' || COALESCE(v_sub_plan_code, 'current') || ' subscription and data remain untouched.',
            '/cloud/billing'
        );
    END IF;

    RETURN QUERY SELECT v_tx_id, p_owner_id, 'FAILED'::TEXT;
END;
$$;

-- 2. Hardened webhook processor using canonical `v_fail_tx_id` for notification deduplication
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

        IF v_sub_found AND v_sub_last_ev IS NOT NULL AND p_event_created_at IS NOT NULL AND p_event_created_at < v_sub_last_ev THEN
            v_status := 'IGNORED';
            v_note := 'Out-of-order stale cancellation ignored; newer subscription state preserved';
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
        ELSE
            v_status := 'IGNORED';
            v_note := 'Cancellation did not match active subscription';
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

-- 3. Re-assert explicit least-privilege `service_role`-only EXECUTE grants
REVOKE ALL ON FUNCTION public.record_razorpay_payment_failure(
    UUID, TEXT, TEXT, TEXT, TEXT, INTEGER, TEXT, TEXT, TEXT, TEXT, TEXT, JSONB
) FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.process_razorpay_webhook_event(
    TEXT, TEXT, TEXT, TIMESTAMPTZ, UUID, TEXT, TEXT, TEXT, TEXT, TEXT,
    INTEGER, TEXT, BOOLEAN, TIMESTAMPTZ, TIMESTAMPTZ, TEXT, TEXT, JSONB
) FROM PUBLIC, anon, authenticated, service_role;

GRANT EXECUTE ON FUNCTION public.record_razorpay_payment_failure(
    UUID, TEXT, TEXT, TEXT, TEXT, INTEGER, TEXT, TEXT, TEXT, TEXT, TEXT, JSONB
) TO service_role;

GRANT EXECUTE ON FUNCTION public.process_razorpay_webhook_event(
    TEXT, TEXT, TEXT, TIMESTAMPTZ, UUID, TEXT, TEXT, TEXT, TEXT, TEXT,
    INTEGER, TEXT, BOOLEAN, TIMESTAMPTZ, TIMESTAMPTZ, TEXT, TEXT, JSONB
) TO service_role;
