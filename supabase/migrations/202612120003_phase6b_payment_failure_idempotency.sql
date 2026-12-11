-- =============================================================================
-- DIGITAL BLACK BOX — PHASE 6B INCREMENTAL MIGRATION:
-- PAYMENT FAILURE IDEMPOTENCY & CONCURRENT RECONCILIATION
-- Target: Supabase PostgreSQL 15+ (single-transaction safe incremental upgrade).
--
-- SCOPE (STRICTLY MINIMAL):
--   Replaces ONLY the two existing Phase 6B PL/pgSQL functions in-place with
--   identical signatures and return shapes:
--     1. public.record_razorpay_payment_failure(...)
--     2. public.process_razorpay_webhook_event(...)
--
-- PRESERVATION GUARANTEES:
--   * Zero table, column, index, trigger, or RLS policy alterations.
--   * Zero mutations to `billing_runtime_config`, `user_subscriptions`,
--     `payment_transactions`, `billing_webhook_events`, or `subscription_audit_logs`.
--   * Preserves all existing accounts, active PRO subscriptions,
--     BETA_GRANDFATHERED complimentary access, and payment history.
--   * Re-asserts explicit least-privilege `service_role`-only EXECUTE grants
--     strictly for the two replaced functions (ZERO `anon`/`authenticated` grants).
--
-- IDEMPOTENCY & CONCURRENCY GUARANTEES:
--   * Serializes per-owner mutations via `pg_advisory_xact_lock(hashtextextended(owner_id, 6102))`.
--   * Duplicate failure calls for the same `provider_payment_id` enrich metadata/invoice
--     in-place and emit ZERO duplicate `PAYMENT_FAILED` audit entries.
--   * Concurrent/sequential browser-vs-webhook failure callbacks where one omits
--     `provider_payment_id` on the same `provider_subscription_id` reconcile onto the
--     single `FAILED` transaction row within 15 minutes with ZERO duplicate rows.
--   * Standalone `payment.failed` webhooks missing `provider_subscription_id` resolve
--     owner/plan/subscription from `payment_transactions` by `provider_payment_id`.
--   * Failed upgrade attempts NEVER demote existing active PRO or BETA_GRANDFATHERED plans.
--
-- DO NOT EXECUTE AGAINST PRODUCTION SUPABASE WITHOUT EXPLICIT OPERATOR APPROVAL.
-- =============================================================================

-- 1. Idempotent, concurrency-safe failed-payment recorder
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
    v_sub_plan_code TEXT := NULL;
    v_sub_status TEXT := NULL;
    v_now TIMESTAMPTZ := pg_catalog.now();
    v_clean_sub TEXT := NULLIF(pg_catalog.btrim(COALESCE(p_provider_subscription_id, '')), '');
    v_clean_inv TEXT := NULLIF(pg_catalog.btrim(COALESCE(p_provider_invoice_id, '')), '');
    v_clean_pay TEXT := NULLIF(pg_catalog.btrim(COALESCE(p_provider_payment_id, '')), '');
    v_safe_plan TEXT := CASE WHEN p_plan_code IN ('FREE', 'PRO', 'BUSINESS') THEN p_plan_code ELSE 'FREE' END;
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

    -- Serialize concurrent browser + webhook failure notifications per owner
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_owner_id::text, 6102));

    -- 1. Deduplicate by exact provider_payment_id first (browser callback + webhook race)
    IF v_clean_pay IS NOT NULL THEN
        SELECT pt.id, pt.owner_id, pt.status INTO v_tx_id, v_tx_owner, v_tx_status
        FROM public.payment_transactions AS pt
        WHERE pt.provider_payment_id = v_clean_pay
        FOR UPDATE;
        IF FOUND THEN
            IF v_tx_owner <> p_owner_id THEN
                RAISE EXCEPTION 'PAYMENT_REPLAY_DETECTED' USING ERRCODE = '42501';
            END IF;
            IF v_tx_status = 'CAPTURED' THEN
                -- Never overwrite an already-captured payment with a delayed failure!
                RETURN QUERY SELECT v_tx_id, p_owner_id, 'CAPTURED'::TEXT;
                RETURN;
            END IF;
            IF v_tx_status = 'FAILED' THEN
                -- Already recorded as FAILED: enrich metadata/invoice silently with ZERO duplicate audit row!
                UPDATE public.payment_transactions AS pt
                SET provider_subscription_id = COALESCE(pt.provider_subscription_id, v_clean_sub),
                    provider_invoice_id = COALESCE(pt.provider_invoice_id, v_clean_inv),
                    metadata = pt.metadata || COALESCE(p_metadata, '{}'::jsonb) || pg_catalog.jsonb_build_object('duplicate_failure_suppressed', TRUE),
                    updated_at = v_now
                WHERE pt.id = v_tx_id;

                -- Close any superseded open CREATED/PENDING slot for the same owner + subscription
                -- (handles race where webhook without subscription_id committed FAILED before browser callback)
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

                RETURN QUERY SELECT v_tx_id, p_owner_id, 'FAILED'::TEXT;
                RETURN;
            END IF;
        END IF;
    END IF;

    -- 2. Bind to open CREATED/PENDING checkout row for this exact owner + subscription
    IF v_tx_id IS NULL AND v_clean_sub IS NOT NULL THEN
        SELECT pt.id INTO v_tx_id
        FROM public.payment_transactions AS pt
        WHERE pt.owner_id = p_owner_id
          AND pt.provider_subscription_id = v_clean_sub
          AND pt.provider_payment_id IS NULL
          AND pt.status IN ('CREATED', 'PENDING')
        ORDER BY pt.created_at DESC
        LIMIT 1
        FOR UPDATE;
    END IF;

    -- 3. Reconcile browser-vs-webhook failure notifications where one lacked provider_payment_id
    IF v_tx_id IS NULL AND v_clean_sub IS NOT NULL THEN
        IF v_clean_pay IS NOT NULL THEN
            -- Browser logged FAILED without payment_id; webhook now supplies payment_id for same attempt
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
            -- Secondary callback/webhook without payment_id (e.g. subscription.pending/halted) after FAILED already recorded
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
    END IF;

    IF v_tx_id IS NOT NULL THEN
        UPDATE public.payment_transactions AS pt
        SET provider_payment_id = COALESCE(v_clean_pay, pt.provider_payment_id),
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
            v_clean_sub,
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

    SELECT us.plan_code, us.status
    INTO v_sub_plan_code, v_sub_status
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
            'provider_subscription_id', v_clean_sub,
            'provider_invoice_id', v_clean_inv,
            'provider_payment_id', v_clean_pay,
            'failure_code', pg_catalog.left(COALESCE(p_failure_code, 'PAYMENT_FAILED'), 80)
        )
    );

    RETURN QUERY SELECT v_tx_id, p_owner_id, 'FAILED'::TEXT;
END;
$$;

-- 2. Atomic, idempotent, out-of-order-safe Razorpay webhook processor
--    (adds `provider_payment_id` owner/plan/subscription fallback resolution for standalone `payment.failed` events)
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
    v_sub_found BOOLEAN := FALSE;
    v_sub_plan_code TEXT := NULL;
    v_sub_status TEXT := NULL;
    v_sub_beta BOOLEAN := FALSE;
    v_sub_provider TEXT := NULL;
    v_sub_ext_id TEXT := NULL;
    v_sub_last_ev TIMESTAMPTZ := NULL;
    v_now TIMESTAMPTZ := pg_catalog.now();
    v_eff_ev_at TIMESTAMPTZ := COALESCE(p_event_created_at, v_now);
    v_status TEXT := 'PROCESSED';
    v_note TEXT := 'Processed successfully';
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
        -- Retry recovery for a previously FAILED webhook record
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
    --    CRITICAL: `subscription.authenticated` and `subscription.activated` NEVER activate paid access!
    IF v_clean_event_type IN ('subscription.authenticated', 'subscription.activated') THEN
        v_status := 'IGNORED';
        v_note := 'Mandate/activation event logged only; awaiting verified captured payment and paid invoice before enabling entitlements';

    ELSIF v_clean_event_type IN ('subscription.charged', 'payment.captured') THEN
        IF COALESCE(p_provider_status_verified, FALSE)
           AND v_plan IN ('PRO', 'BUSINESS')
           AND v_clean_plan_id IS NOT NULL
           AND v_clean_sub IS NOT NULL
           AND v_clean_inv IS NOT NULL
           AND v_clean_pay IS NOT NULL THEN
            PERFORM 1 FROM public.verify_and_activate_razorpay_payment(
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
                p_event_created_at,
                'BILLING_WEBHOOK',
                v_clean_event_id,
                COALESCE(p_metadata, '{}'::jsonb) || pg_catalog.jsonb_build_object('webhook_event', v_clean_event_type)
            );
            v_note := 'Verified captured payment & paid invoice confirmed; subscription activated via webhook';
        ELSE
            v_status := 'IGNORED';
            v_note := 'Charge event lacked verified captured payment, paid invoice, or matching plan; activation withheld';
        END IF;

    ELSIF v_clean_event_type IN ('payment.failed', 'subscription.halted', 'subscription.pending') THEN
        PERFORM 1 FROM public.record_razorpay_payment_failure(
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
            COALESCE(p_metadata, '{}'::jsonb) || pg_catalog.jsonb_build_object('webhook_event', v_clean_event_type)
        );

        PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_owner::text, 6102));
        SELECT us.plan_code, us.status, us.beta_grandfathered, us.billing_provider, us.external_subscription_id, us.last_billing_event_at
        INTO v_sub_plan_code, v_sub_status, v_sub_beta, v_sub_provider, v_sub_ext_id, v_sub_last_ev
        FROM public.user_subscriptions AS us
        WHERE us.owner_id = v_owner
        FOR UPDATE;
        v_sub_found := FOUND;

        IF v_sub_found AND v_sub_last_ev IS NOT NULL AND p_event_created_at IS NOT NULL AND p_event_created_at < v_sub_last_ev THEN
            v_status := 'IGNORED';
            v_note := 'Out-of-order stale failure event logged to history only; newer subscription state preserved';
        ELSIF v_sub_found
           AND v_clean_sub IS NOT NULL
           AND v_sub_provider = 'RAZORPAY'
           AND v_sub_ext_id = v_clean_sub THEN
            IF COALESCE(v_sub_beta, FALSE) THEN
                UPDATE public.user_subscriptions AS us
                SET plan_code = 'PRO',
                    status = 'BETA_GRANDFATHERED',
                    billing_provider = 'BETA_COMPLIMENTARY',
                    last_billing_event_at = GREATEST(COALESCE(us.last_billing_event_at, v_eff_ev_at), v_eff_ev_at),
                    updated_at = v_now
                WHERE us.owner_id = v_owner;
                v_note := 'Failed renewal logged; complimentary BETA_GRANDFATHERED PRO access preserved';
            ELSE
                UPDATE public.user_subscriptions AS us
                SET status = 'PAST_DUE',
                    last_billing_event_at = GREATEST(COALESCE(us.last_billing_event_at, v_eff_ev_at), v_eff_ev_at),
                    updated_at = v_now
                WHERE us.owner_id = v_owner;
                v_note := 'Failed payment logged; paid subscription transitioned to PAST_DUE (data preserved)';
            END IF;
        ELSE
            v_note := 'Failed checkout logged; existing subscription preserved untouched';
        END IF;

    ELSIF v_clean_event_type IN ('subscription.cancelled', 'subscription.completed') THEN
        PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_owner::text, 6102));
        SELECT us.plan_code, us.status, us.beta_grandfathered, us.billing_provider, us.external_subscription_id, us.last_billing_event_at
        INTO v_sub_plan_code, v_sub_status, v_sub_beta, v_sub_provider, v_sub_ext_id, v_sub_last_ev
        FROM public.user_subscriptions AS us
        WHERE us.owner_id = v_owner
        FOR UPDATE;
        v_sub_found := FOUND;

        IF v_sub_found AND v_sub_last_ev IS NOT NULL AND p_event_created_at IS NOT NULL AND p_event_created_at < v_sub_last_ev THEN
            v_status := 'IGNORED';
            v_note := 'Out-of-order stale cancellation ignored; newer subscription state preserved';
        ELSIF v_sub_found AND (v_clean_sub IS NULL OR v_sub_ext_id = v_clean_sub) THEN
            IF COALESCE(v_sub_beta, FALSE) THEN
                UPDATE public.user_subscriptions AS us
                SET plan_code = 'PRO',
                    status = 'BETA_GRANDFATHERED',
                    billing_provider = 'BETA_COMPLIMENTARY',
                    cancel_at_period_end = FALSE,
                    last_billing_event_at = GREATEST(COALESCE(us.last_billing_event_at, v_eff_ev_at), v_eff_ev_at),
                    updated_at = v_now
                WHERE us.owner_id = v_owner;

                INSERT INTO public.subscription_audit_logs (
                    owner_id, actor_type, actor_id, action,
                    previous_plan_code, new_plan_code, previous_status, new_status, metadata
                )
                VALUES (
                    v_owner, 'BILLING_WEBHOOK', v_clean_event_id, 'SUBSCRIPTION_CANCELED_BETA_RESTORED',
                    v_sub_plan_code, 'PRO', v_sub_status, 'BETA_GRANDFATHERED',
                    pg_catalog.jsonb_build_object('webhook_event', v_clean_event_type, 'provider_subscription_id', v_clean_sub)
                );
                v_note := 'Razorpay subscription ended; complimentary BETA_GRANDFATHERED PRO access restored';
            ELSE
                UPDATE public.user_subscriptions AS us
                SET status = 'CANCELED',
                    cancel_at_period_end = FALSE,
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
                    pg_catalog.jsonb_build_object('webhook_event', v_clean_event_type, 'provider_subscription_id', v_clean_sub)
                );
                v_note := 'Subscription canceled non-destructively (customer data preserved)';
            END IF;
        ELSE
            v_status := 'IGNORED';
            v_note := 'Cancellation did not match active subscription';
        END IF;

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

-- 3. Re-assert targeted least-privilege EXECUTE grants ONLY for the two replaced functions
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
