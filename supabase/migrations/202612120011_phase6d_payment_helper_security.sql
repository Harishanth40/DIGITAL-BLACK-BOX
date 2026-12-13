-- Phase 6D: Payment helper security hardening
-- Migration 0011
-- Enforce payment identity and environment consistency.
-- Protect capture and failure checkout mutations.
-- Prevent implicit cross-mode subscription replacement.
-- Require approved provider plan configuration.

CREATE OR REPLACE FUNCTION public.apply_razorpay_verified_charge_v2(p_owner_id uuid, p_plan_code text, p_provider_plan_id text, p_provider_subscription_id text, p_provider_invoice_id text, p_provider_payment_id text, p_amount_minor integer, p_currency_code text DEFAULT 'INR'::text, p_signature_verified boolean DEFAULT false, p_provider_status_verified boolean DEFAULT false, p_current_period_start timestamp with time zone DEFAULT NULL::timestamp with time zone, p_current_period_end timestamp with time zone DEFAULT NULL::timestamp with time zone, p_next_billing_at timestamp with time zone DEFAULT NULL::timestamp with time zone, p_provider_status text DEFAULT 'ACTIVE'::text, p_invoice_short_url text DEFAULT NULL::text, p_event_created_at timestamp with time zone DEFAULT NULL::timestamp with time zone, p_actor_type text DEFAULT 'SYSTEM'::text, p_actor_id text DEFAULT 'billing-checkout'::text, p_metadata jsonb DEFAULT '{}'::jsonb)
 RETURNS TABLE(transaction_id uuid, owner_id uuid, plan_code text, subscription_status text, payment_status text, already_processed boolean, transaction_kind text, superseded_subscription_id text, renewal_count integer)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
#variable_conflict use_column
DECLARE
    v_is_test BOOLEAN := TRUE;
    v_env_name TEXT := 'production';
    v_plan_price INTEGER := NULL;
    v_plan_rzp_id TEXT := NULL;
    v_tx_id UUID := NULL;
    v_tx_owner UUID := NULL;
    v_tx_sub TEXT := NULL;
    v_tx_status TEXT := NULL;
    v_tx_is_test BOOLEAN := NULL;
    v_inv_is_test BOOLEAN := NULL;
    v_tx_kind TEXT := 'INITIAL';
    v_inv_tx_id UUID := NULL;
    v_inv_owner UUID := NULL;
    v_inv_pay TEXT := NULL;
    v_inv_kind TEXT := NULL;
    v_inv_status TEXT := NULL;
    v_prev_found BOOLEAN := FALSE;
    v_prev_plan_code TEXT := NULL;
    v_prev_status TEXT := NULL;
    v_prev_beta BOOLEAN := FALSE;
    v_prev_provider TEXT := NULL;
    v_prev_ext_sub TEXT := NULL;
    v_prev_prov_status TEXT := 'NONE';
    v_prev_period_end TIMESTAMPTZ := NULL;
    v_prev_event_at TIMESTAMPTZ := NULL;
    v_prev_renewal_count INTEGER := 0;
    v_prev_superseded TEXT := NULL;
    v_prev_superseded_status TEXT := 'NONE';
    v_now TIMESTAMPTZ := pg_catalog.now();
    v_period_start TIMESTAMPTZ := COALESCE(p_current_period_start, v_now);
    v_period_end TIMESTAMPTZ := COALESCE(p_current_period_end, COALESCE(p_current_period_start, v_now) + INTERVAL '30 days');
    v_eff_period_end TIMESTAMPTZ := NULL;
    v_next_billing TIMESTAMPTZ := NULL;
    v_eff_event_at TIMESTAMPTZ := COALESCE(p_event_created_at, v_now);
    v_clean_plan_id TEXT := pg_catalog.btrim(COALESCE(p_provider_plan_id, ''));
    v_clean_sub TEXT := pg_catalog.btrim(COALESCE(p_provider_subscription_id, ''));
    v_clean_inv TEXT := pg_catalog.btrim(COALESCE(p_provider_invoice_id, ''));
    v_clean_pay TEXT := pg_catalog.btrim(COALESCE(p_provider_payment_id, ''));
    v_clean_prov_status TEXT := CASE
        WHEN pg_catalog.upper(pg_catalog.btrim(COALESCE(p_provider_status, 'ACTIVE'))) IN ('ACTIVE', 'COMPLETED')
            THEN pg_catalog.upper(pg_catalog.btrim(COALESCE(p_provider_status, 'ACTIVE')))
        ELSE 'ACTIVE'
    END;
    v_safe_inv_url TEXT := public.sanitize_razorpay_hosted_url(p_invoice_short_url);
    v_audit_action TEXT := 'PAYMENT_VERIFIED_SUBSCRIPTION_ACTIVATED';
    v_notif_cat TEXT := 'ACTIVATED';
    v_notif_title TEXT := '';
    v_notif_msg TEXT := '';
    v_superseded_sub TEXT := NULL;
    v_superseded_status TEXT := 'NONE';
    v_new_renewal_count INTEGER := 0;
    v_meta_mode TEXT := NULLIF(pg_catalog.lower(pg_catalog.btrim(COALESCE(p_metadata->>'billing_mode', ''))), '');
BEGIN
    SELECT rt.is_test_mode, rt.environment_name
    INTO v_is_test, v_env_name
    FROM public.assert_billing_runtime_mode('LIFECYCLE', v_meta_mode) AS rt;

    IF NOT COALESCE(p_signature_verified, FALSE) OR NOT COALESCE(p_provider_status_verified, FALSE) THEN
        RAISE EXCEPTION 'PAYMENT_VERIFICATION_REQUIRED' USING ERRCODE = '42501';
    END IF;

    IF p_plan_code NOT IN ('PRO', 'BUSINESS') THEN
        RAISE EXCEPTION 'PAID_PLAN_REQUIRED' USING ERRCODE = '22023';
    END IF;

    IF p_currency_code <> 'INR' THEN
        RAISE EXCEPTION 'UNSUPPORTED_CURRENCY' USING ERRCODE = '22023';
    END IF;

    IF pg_catalog.char_length(v_clean_plan_id) < 6 OR v_clean_plan_id NOT LIKE 'plan_%' THEN
        RAISE EXCEPTION 'INVALID_PROVIDER_PLAN_ID' USING ERRCODE = '22023';
    END IF;

    IF pg_catalog.char_length(v_clean_sub) < 6 OR v_clean_sub NOT LIKE 'sub_%' THEN
        RAISE EXCEPTION 'INVALID_PROVIDER_SUBSCRIPTION_ID' USING ERRCODE = '22023';
    END IF;

    IF pg_catalog.char_length(v_clean_inv) < 6 OR v_clean_inv NOT LIKE 'inv_%' THEN
        RAISE EXCEPTION 'INVALID_PROVIDER_INVOICE_ID' USING ERRCODE = '22023';
    END IF;

    IF pg_catalog.char_length(v_clean_pay) < 6 OR v_clean_pay NOT LIKE 'pay_%' THEN
        RAISE EXCEPTION 'INVALID_PROVIDER_PAYMENT_ID' USING ERRCODE = '22023';
    END IF;

    IF p_actor_type NOT IN ('SYSTEM', 'ADMIN', 'BILLING_WEBHOOK', 'MIGRATION') THEN
        RAISE EXCEPTION 'INVALID_ACTOR_TYPE' USING ERRCODE = '22023';
    END IF;

    SELECT
        sp.price_monthly_minor,
        CASE WHEN v_is_test THEN sp.razorpay_test_plan_id ELSE sp.razorpay_live_plan_id END
    INTO v_plan_price, v_plan_rzp_id
    FROM public.subscription_plans AS sp
    WHERE sp.plan_code = p_plan_code
      AND sp.is_active = TRUE;

    IF NOT FOUND OR v_plan_price IS NULL OR v_plan_price <= 0 THEN
        RAISE EXCEPTION 'INVALID_PLAN_CODE' USING ERRCODE = '22023';
    END IF;

    IF p_amount_minor IS NULL OR p_amount_minor <> v_plan_price THEN
        RAISE EXCEPTION 'EXACT_AMOUNT_MISMATCH' USING ERRCODE = '22023';
    END IF;

    IF NOT v_is_test AND EXISTS (
        SELECT 1 FROM public.subscription_plans AS sp
        WHERE sp.razorpay_test_plan_id IS NOT NULL
          AND pg_catalog.btrim(sp.razorpay_test_plan_id) = v_clean_plan_id
    ) THEN
        RAISE EXCEPTION 'TEST_PLAN_FORBIDDEN_IN_PRODUCTION' USING ERRCODE = '42501';
    END IF;

    IF v_is_test AND EXISTS (
        SELECT 1 FROM public.subscription_plans AS sp
        WHERE sp.razorpay_live_plan_id IS NOT NULL
          AND pg_catalog.btrim(sp.razorpay_live_plan_id) = v_clean_plan_id
    ) THEN
        RAISE EXCEPTION 'LIVE_PLAN_FORBIDDEN_IN_NON_PRODUCTION' USING ERRCODE = '42501';
    END IF;

    IF v_plan_rzp_id IS NULL
       OR pg_catalog.btrim(v_plan_rzp_id) = '' THEN
        RAISE EXCEPTION 'RAZORPAY_PLAN_NOT_CONFIGURED'
            USING ERRCODE = '42501';
    END IF;

    IF pg_catalog.btrim(v_plan_rzp_id)
       !~ '^plan_[A-Za-z0-9]{6,64}$' THEN
        RAISE EXCEPTION 'INVALID_CONFIGURED_PROVIDER_PLAN_ID'
            USING ERRCODE = '42501';
    END IF;

    IF pg_catalog.btrim(v_plan_rzp_id) <> v_clean_plan_id THEN
        RAISE EXCEPTION 'PROVIDER_PLAN_MISMATCH' USING ERRCODE = '42501';
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_owner_id::text, 6102));

    IF EXISTS (
        SELECT 1
        FROM public.payment_transactions AS pt
        WHERE (
            pt.provider_payment_id = v_clean_pay
            OR pt.provider_subscription_id = v_clean_sub
            OR pt.provider_invoice_id = v_clean_inv
        )
        AND pt.is_test_mode IS DISTINCT FROM v_is_test
    ) THEN
        RAISE EXCEPTION 'PAYMENT_ENVIRONMENT_MISMATCH'
            USING ERRCODE = '42501';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM public.payment_transactions AS pt
        WHERE (
            pt.provider_payment_id = v_clean_pay
            OR pt.provider_subscription_id = v_clean_sub
            OR pt.provider_invoice_id = v_clean_inv
        )
        AND pt.owner_id IS DISTINCT FROM p_owner_id
    ) THEN
        RAISE EXCEPTION 'PAYMENT_IDENTITY_MISMATCH'
            USING ERRCODE = '42501';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM public.payment_transactions AS pt
        WHERE pt.provider_payment_id = v_clean_pay
          AND (
              (v_clean_sub IS NOT NULL
               AND pt.provider_subscription_id IS NOT NULL
               AND pt.provider_subscription_id <> v_clean_sub)
              OR
              (v_clean_inv IS NOT NULL
               AND pt.provider_invoice_id IS NOT NULL
               AND pt.provider_invoice_id <> v_clean_inv)
          )
    ) THEN
        RAISE EXCEPTION 'PAYMENT_IDENTITY_MISMATCH'
            USING ERRCODE = '42501';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM public.user_subscriptions AS us
        WHERE us.external_subscription_id = v_clean_sub
          AND us.billing_provider = 'RAZORPAY'
          AND (
              us.owner_id IS DISTINCT FROM p_owner_id
              OR us.is_test_subscription
                  IS DISTINCT FROM v_is_test
          )
    ) THEN
        RAISE EXCEPTION 'SUBSCRIPTION_IDENTITY_OR_MODE_MISMATCH'
            USING ERRCODE = '42501';
    END IF;


    SELECT
        us.plan_code,
        us.status,
        us.beta_grandfathered,
        us.billing_provider,
        us.external_subscription_id,
        us.provider_status,
        us.current_period_end,
        us.last_billing_event_at,
        us.renewal_count,
        us.superseded_subscription_id,
        us.superseded_cancel_status
    INTO
        v_prev_plan_code,
        v_prev_status,
        v_prev_beta,
        v_prev_provider,
        v_prev_ext_sub,
        v_prev_prov_status,
        v_prev_period_end,
        v_prev_event_at,
        v_prev_renewal_count,
        v_prev_superseded,
        v_prev_superseded_status
    FROM public.user_subscriptions AS us
    WHERE us.owner_id = p_owner_id
    FOR UPDATE;
    v_prev_found := FOUND;

    IF v_prev_found
       AND v_prev_provider = 'RAZORPAY'
       AND v_prev_ext_sub IS NOT NULL
       AND EXISTS (
           SELECT 1
           FROM public.user_subscriptions AS us
           WHERE us.owner_id = p_owner_id
             AND us.is_test_subscription
                 IS DISTINCT FROM v_is_test
       ) THEN
        RAISE EXCEPTION 'SUBSCRIPTION_ENVIRONMENT_MISMATCH'
            USING ERRCODE = '42501';
    END IF;

    -- 2. Strict payment replay / idempotency check (protects CAPTURED, PARTIALLY_REFUNDED, REFUNDED, DISPUTED!)
    SELECT pt.id, pt.owner_id, pt.provider_subscription_id, pt.status, pt.transaction_kind, pt.is_test_mode
    INTO v_tx_id, v_tx_owner, v_tx_sub, v_tx_status, v_tx_kind, v_tx_is_test
    FROM public.payment_transactions AS pt
    WHERE pt.provider_payment_id = v_clean_pay
    FOR UPDATE;

    IF FOUND THEN
        IF v_tx_is_test IS DISTINCT FROM v_is_test THEN
            RAISE EXCEPTION 'PAYMENT_ENVIRONMENT_MISMATCH'
                USING ERRCODE = '42501';
        END IF;

        IF v_tx_owner <> p_owner_id OR COALESCE(v_tx_sub, '') <> v_clean_sub THEN
            RAISE EXCEPTION 'PAYMENT_REPLAY_DETECTED' USING ERRCODE = '42501';
        END IF;
        IF v_tx_status IN ('CAPTURED', 'PARTIALLY_REFUNDED', 'REFUNDED', 'DISPUTED') THEN
            RETURN QUERY SELECT
                v_tx_id,
                p_owner_id,
                COALESCE(v_prev_plan_code, p_plan_code),
                COALESCE(v_prev_status, 'ACTIVE'),
                v_tx_status,
                TRUE,
                COALESCE(v_tx_kind, 'INITIAL'),
                CASE WHEN v_prev_superseded_status IN ('PENDING', 'RETRY_PENDING') THEN v_prev_superseded ELSE NULL END,
                COALESCE(v_prev_renewal_count, 0);
            RETURN;
        END IF;
    END IF;

    -- 3. Strict settled-invoice replay / idempotency check
    SELECT pt.id, pt.owner_id, pt.provider_payment_id, pt.transaction_kind, pt.status, pt.is_test_mode
    INTO v_inv_tx_id, v_inv_owner, v_inv_pay, v_inv_kind, v_inv_status, v_inv_is_test
    FROM public.payment_transactions AS pt
    WHERE pt.provider_invoice_id = v_clean_inv
      AND pt.status IN ('CAPTURED', 'PARTIALLY_REFUNDED', 'REFUNDED', 'DISPUTED')
    FOR UPDATE;

    IF FOUND THEN
        IF v_inv_is_test IS DISTINCT FROM v_is_test THEN
            RAISE EXCEPTION 'PAYMENT_ENVIRONMENT_MISMATCH'
                USING ERRCODE = '42501';
        END IF;

        IF v_inv_owner <> p_owner_id OR COALESCE(v_inv_pay, '') <> v_clean_pay THEN
            RAISE EXCEPTION 'INVOICE_REPLAY_DETECTED' USING ERRCODE = '42501';
        END IF;
        RETURN QUERY SELECT
            v_inv_tx_id,
            p_owner_id,
            COALESCE(v_prev_plan_code, p_plan_code),
            COALESCE(v_prev_status, 'ACTIVE'),
            v_inv_status,
            TRUE,
            COALESCE(v_inv_kind, 'INITIAL'),
            CASE WHEN v_prev_superseded_status IN ('PENDING', 'RETRY_PENDING') THEN v_prev_superseded ELSE NULL END,
            COALESCE(v_prev_renewal_count, 0);
        RETURN;
    END IF;

    -- 4. Determine lifecycle transaction kind
    IF v_prev_found AND v_prev_ext_sub IS NOT NULL AND v_prev_ext_sub = v_clean_sub THEN
        IF v_prev_status = 'PAST_DUE' THEN
            v_tx_kind := 'RETRY_RECOVERY';
            v_audit_action := 'RENEWAL_RECOVERED';
            v_notif_cat := 'RECOVERED';
            v_notif_title := p_plan_code || ' RENEWAL RECOVERED';
            v_notif_msg := 'Your recurring payment succeeded and your ' || p_plan_code || ' subscription is active again.';
        ELSE
            v_tx_kind := 'RENEWAL';
            v_audit_action := 'SUBSCRIPTION_RENEWED';
            v_notif_cat := 'RENEWAL_SUCCEEDED';
            v_notif_title := p_plan_code || ' SUBSCRIPTION RENEWED';
            v_notif_msg := 'Automatic monthly renewal succeeded for your ' || p_plan_code || ' plan.';
        END IF;
        v_new_renewal_count := COALESCE(v_prev_renewal_count, 0) + 1;
        v_eff_period_end := CASE
            WHEN v_prev_period_end IS NOT NULL THEN GREATEST(v_prev_period_end, v_period_end)
            ELSE v_period_end
        END;
    ELSIF v_prev_found
          AND v_prev_plan_code = 'PRO'
          AND p_plan_code = 'BUSINESS'
          AND v_prev_status IN ('ACTIVE', 'PAST_DUE', 'BETA_GRANDFATHERED') THEN
        v_tx_kind := 'UPGRADE';
        v_audit_action := 'SUBSCRIPTION_UPGRADED';
        v_notif_cat := 'UPGRADED';
        v_notif_title := 'UPGRADED TO BUSINESS PLAN';
        v_notif_msg := 'Your verified upgrade to BUSINESS (20 devices, 30-day retention, fleet analytics) is active immediately.';
        v_new_renewal_count := 0;
        v_eff_period_end := v_period_end;
        IF v_prev_provider = 'RAZORPAY'
           AND v_prev_ext_sub IS NOT NULL
           AND v_prev_ext_sub <> v_clean_sub
           AND v_prev_prov_status NOT IN ('CANCELLED', 'COMPLETED', 'EXPIRED') THEN
            v_superseded_sub := v_prev_ext_sub;
            v_superseded_status := 'PENDING';
        END IF;
    ELSE
        v_tx_kind := 'INITIAL';
        v_audit_action := CASE WHEN v_prev_found THEN 'PAYMENT_VERIFIED_SUBSCRIPTION_ACTIVATED' ELSE 'SUBSCRIPTION_CREATED' END;
        v_notif_cat := 'ACTIVATED';
        v_notif_title := p_plan_code || ' PLAN ACTIVATED';
        v_notif_msg := 'Verified payment confirmed. Your ' || p_plan_code || ' subscription is now active.';
        v_new_renewal_count := 0;
        v_eff_period_end := v_period_end;
        IF v_prev_found
           AND v_prev_provider = 'RAZORPAY'
           AND v_prev_ext_sub IS NOT NULL
           AND v_prev_ext_sub <> v_clean_sub
           AND v_prev_prov_status IN ('ACTIVE', 'PENDING', 'HALTED') THEN
            v_superseded_sub := v_prev_ext_sub;
            v_superseded_status := 'PENDING';
        END IF;
    END IF;

    -- 5. Bind to existing CREATED checkout row or insert captured row
    IF v_tx_id IS NULL THEN
        SELECT pt.id
        INTO v_tx_id
        FROM public.payment_transactions AS pt
        WHERE pt.owner_id = p_owner_id
          AND pt.plan_code = p_plan_code
          AND pt.is_test_mode = v_is_test
          AND pt.provider_subscription_id = v_clean_sub
          AND pt.provider_payment_id IS NULL
          AND pt.status IN ('CREATED', 'PENDING', 'AUTHENTICATED')
        ORDER BY pt.created_at DESC
        LIMIT 1
        FOR UPDATE;
    END IF;

    IF v_tx_id IS NOT NULL THEN
        UPDATE public.payment_transactions AS pt
        SET transaction_kind = v_tx_kind,
            provider_plan_id = v_clean_plan_id,
            provider_invoice_id = v_clean_inv,
            provider_payment_id = v_clean_pay,
            billing_period_start = v_period_start,
            billing_period_end = v_eff_period_end,
            invoice_short_url = COALESCE(v_safe_inv_url, pt.invoice_short_url),
            amount_minor = v_plan_price,
            status = 'CAPTURED',
            signature_verified = TRUE,
            provider_status_verified = TRUE,
            failure_code = '',
            failure_reason = '',
            metadata = pt.metadata || COALESCE(p_metadata, '{}'::jsonb),
            updated_at = v_now
        WHERE pt.id = v_tx_id
          AND pt.is_test_mode = v_is_test;

        IF NOT FOUND THEN
            RAISE EXCEPTION 'PAYMENT_ENVIRONMENT_MISMATCH'
                USING ERRCODE = '42501';
        END IF;
    ELSE
        INSERT INTO public.payment_transactions (
            owner_id,
            plan_code,
            billing_provider,
            is_test_mode,
            transaction_kind,
            provider_plan_id,
            provider_subscription_id,
            provider_invoice_id,
            provider_payment_id,
            billing_period_start,
            billing_period_end,
            invoice_short_url,
            amount_minor,
            currency_code,
            status,
            signature_verified,
            provider_status_verified,
            metadata
        )
        VALUES (
            p_owner_id,
            p_plan_code,
            'RAZORPAY',
            v_is_test,
            v_tx_kind,
            v_clean_plan_id,
            v_clean_sub,
            v_clean_inv,
            v_clean_pay,
            v_period_start,
            v_eff_period_end,
            v_safe_inv_url,
            v_plan_price,
            'INR',
            'CAPTURED',
            TRUE,
            TRUE,
            COALESCE(p_metadata, '{}'::jsonb)
        )
        RETURNING id INTO v_tx_id;
    END IF;

    -- 6. Guard against late/recurring charges on a superseded, full-refunded, or dispute-lost
    --    subscription (`v_prev_ext_sub` may be NULL after full refund or lost dispute!):
    --    NEVER re-activate a revoked/replaced subscription; flag for immediate cancellation retry!
    IF v_prev_found
       AND v_prev_superseded IS NOT NULL
       AND v_clean_sub = v_prev_superseded
       AND COALESCE(v_prev_ext_sub, '') <> v_clean_sub THEN
        UPDATE public.user_subscriptions AS us
        SET superseded_cancel_status = CASE
                WHEN us.superseded_cancel_status = 'CANCELED' THEN 'CANCELED'
                ELSE 'RETRY_PENDING'
            END,
            updated_at = v_now
        WHERE us.owner_id = p_owner_id;

        INSERT INTO public.subscription_audit_logs (
            owner_id, actor_type, actor_id, action,
            previous_plan_code, new_plan_code, previous_status, new_status, metadata
        )
        VALUES (
            p_owner_id,
            p_actor_type,
            pg_catalog.left(COALESCE(p_actor_id, 'razorpay-webhook'), 128),
            'SUPERSEDED_SUBSCRIPTION_LATE_CHARGE',
            v_prev_plan_code,
            v_prev_plan_code,
            v_prev_status,
            v_prev_status,
            pg_catalog.jsonb_build_object(
                'superseded_subscription_id', v_clean_sub,
                'active_subscription_id', v_prev_ext_sub,
                'provider_payment_id', v_clean_pay,
                'provider_invoice_id', v_clean_inv,
                'test_mode', v_is_test
            )
        );

        PERFORM public.emit_billing_notification(
            p_owner_id,
            'superseded_late:' || v_clean_pay,
            'UPGRADED',
            'WARNING',
            'LATE CHARGE ON REPLACED OR REFUNDED SUBSCRIPTION DETECTED',
            'Your ' || COALESCE(v_prev_plan_code, 'current') || ' plan state was preserved. We queued immediate cancellation cleanup for the prior subscription so it will not auto-bill again.',
            '/cloud/billing'
        );

        RETURN QUERY SELECT
            v_tx_id,
            p_owner_id,
            v_prev_plan_code,
            v_prev_status,
            'CAPTURED'::TEXT,
            FALSE,
            v_tx_kind,
            v_prev_superseded,
            COALESCE(v_prev_renewal_count, 0);
        RETURN;
    END IF;

    -- 6B. Guard against concurrent overlapping subscriptions
    IF v_prev_found
       AND v_prev_provider = 'RAZORPAY'
       AND v_prev_ext_sub IS NOT NULL
       AND v_prev_ext_sub <> v_clean_sub
       AND v_prev_status IN ('ACTIVE', 'PAST_DUE')
       AND v_prev_period_end IS NOT NULL
       AND v_prev_period_end > v_now
       AND (
           (v_prev_plan_code = 'BUSINESS' AND p_plan_code = 'PRO')
           OR (v_prev_plan_code = p_plan_code AND v_prev_status = 'ACTIVE')
       ) THEN
        UPDATE public.user_subscriptions AS us
        SET superseded_subscription_id = v_clean_sub,
            superseded_cancel_status = 'PENDING',
            updated_at = v_now
        WHERE us.owner_id = p_owner_id;

        INSERT INTO public.subscription_audit_logs (
            owner_id, actor_type, actor_id, action,
            previous_plan_code, new_plan_code, previous_status, new_status, metadata
        )
        VALUES (
            p_owner_id,
            p_actor_type,
            pg_catalog.left(COALESCE(p_actor_id, 'billing-checkout'), 128),
            CASE
                WHEN v_prev_plan_code = 'BUSINESS' AND p_plan_code = 'PRO'
                    THEN 'OVERLAPPING_SUBSCRIPTION_AUTO_CANCELED'
                ELSE 'DUPLICATE_SUBSCRIPTION_AUTO_CANCELED'
            END,
            v_prev_plan_code,
            v_prev_plan_code,
            v_prev_status,
            v_prev_status,
            pg_catalog.jsonb_build_object(
                'kept_active_subscription_id', v_prev_ext_sub,
                'canceled_overlapping_subscription_id', v_clean_sub,
                'provider_payment_id', v_clean_pay,
                'provider_invoice_id', v_clean_inv,
                'test_mode', v_is_test
            )
        );

        PERFORM public.emit_billing_notification(
            p_owner_id,
            'overlap_cancel:' || v_clean_pay,
            'UPGRADED',
            'WARNING',
            'DUPLICATE SUBSCRIPTION PREVENTED',
            'Your active ' || v_prev_plan_code || ' plan was preserved and an overlapping recurring subscription was queued for immediate cancellation to prevent double billing.',
            '/cloud/billing'
        );

        RETURN QUERY SELECT
            v_tx_id,
            p_owner_id,
            v_prev_plan_code,
            v_prev_status,
            'CAPTURED'::TEXT,
            FALSE,
            v_tx_kind,
            v_clean_sub,
            COALESCE(v_prev_renewal_count, 0);
        RETURN;
    END IF;

    -- 7. Guard out-of-order stale events
    IF v_prev_found AND (
        (v_prev_event_at IS NOT NULL AND p_event_created_at IS NOT NULL AND p_event_created_at < v_prev_event_at)
        OR (
            v_prev_ext_sub IS NOT NULL
            AND v_prev_ext_sub = v_clean_sub
            AND v_prev_period_end IS NOT NULL
            AND p_current_period_end IS NOT NULL
            AND p_current_period_end < v_prev_period_end
        )
    ) THEN
        RETURN QUERY SELECT
            v_tx_id,
            p_owner_id,
            v_prev_plan_code,
            v_prev_status,
            'CAPTURED'::TEXT,
            FALSE,
            v_tx_kind,
            NULL::TEXT,
            COALESCE(v_prev_renewal_count, 0);
        RETURN;
    END IF;

    v_next_billing := CASE
        WHEN v_clean_prov_status = 'COMPLETED' THEN NULL
        ELSE COALESCE(p_next_billing_at, v_eff_period_end)
    END;

    INSERT INTO public.user_subscriptions (
        owner_id,
        plan_code,
        status,
        beta_grandfathered,
        is_test_subscription,
        billing_provider,
        external_subscription_id,
        provider_status,
        current_period_start,
        current_period_end,
        next_billing_at,
        canceled_at,
        renewal_count,
        payment_retry_url,
        last_failure_code,
        last_failure_reason,
        superseded_subscription_id,
        superseded_cancel_status,
        last_billing_event_at,
        cancel_at_period_end,
        downgrade_target_plan_code,
        updated_at
    )
    VALUES (
        p_owner_id,
        p_plan_code,
        'ACTIVE',
        COALESCE(v_prev_beta, FALSE),
        v_is_test,
        'RAZORPAY',
        v_clean_sub,
        v_clean_prov_status,
        v_period_start,
        v_eff_period_end,
        v_next_billing,
        NULL,
        v_new_renewal_count,
        NULL,
        '',
        '',
        v_superseded_sub,
        v_superseded_status,
        v_eff_event_at,
        FALSE,
        NULL,
        v_now
    )
    ON CONFLICT (owner_id) DO UPDATE SET
        plan_code = EXCLUDED.plan_code,
        status = 'ACTIVE',
        beta_grandfathered = public.user_subscriptions.beta_grandfathered,
        is_test_subscription = EXCLUDED.is_test_subscription,
        billing_provider = 'RAZORPAY',
        external_subscription_id = EXCLUDED.external_subscription_id,
        provider_status = EXCLUDED.provider_status,
        current_period_start = EXCLUDED.current_period_start,
        current_period_end = EXCLUDED.current_period_end,
        next_billing_at = EXCLUDED.next_billing_at,
        canceled_at = NULL,
        renewal_count = EXCLUDED.renewal_count,
        payment_retry_url = NULL,
        last_failure_code = '',
        last_failure_reason = '',
        superseded_subscription_id = COALESCE(EXCLUDED.superseded_subscription_id, public.user_subscriptions.superseded_subscription_id),
        superseded_cancel_status = CASE
            WHEN EXCLUDED.superseded_subscription_id IS NOT NULL THEN EXCLUDED.superseded_cancel_status
            ELSE public.user_subscriptions.superseded_cancel_status
        END,
        last_billing_event_at = GREATEST(COALESCE(public.user_subscriptions.last_billing_event_at, EXCLUDED.last_billing_event_at), EXCLUDED.last_billing_event_at),
        cancel_at_period_end = FALSE,
        downgrade_target_plan_code = NULL,
        updated_at = v_now;

    INSERT INTO public.subscription_audit_logs (
        owner_id, actor_type, actor_id, action,
        previous_plan_code, new_plan_code, previous_status, new_status, metadata
    )
    VALUES (
        p_owner_id,
        p_actor_type,
        pg_catalog.left(COALESCE(p_actor_id, 'billing-checkout'), 128),
        v_audit_action,
        v_prev_plan_code,
        p_plan_code,
        v_prev_status,
        'ACTIVE',
        pg_catalog.jsonb_build_object(
            'provider', 'RAZORPAY',
            'test_mode', v_is_test,
            'environment', v_env_name,
            'transaction_kind', v_tx_kind,
            'transaction_id', v_tx_id,
            'provider_plan_id', v_clean_plan_id,
            'provider_subscription_id', v_clean_sub,
            'provider_invoice_id', v_clean_inv,
            'provider_payment_id', v_clean_pay,
            'amount_minor', v_plan_price,
            'renewal_count', v_new_renewal_count,
            'superseded_subscription_id', v_superseded_sub
        )
    );

    PERFORM public.emit_billing_notification(
        p_owner_id,
        'charge:' || v_clean_pay,
        v_notif_cat,
        'INFO',
        v_notif_title,
        v_notif_msg,
        COALESCE(v_safe_inv_url, '/cloud/billing')
    );

    RETURN QUERY SELECT
        v_tx_id,
        p_owner_id,
        p_plan_code,
        'ACTIVE'::TEXT,
        'CAPTURED'::TEXT,
        FALSE,
        v_tx_kind,
        v_superseded_sub,
        v_new_renewal_count;
END;
$function$;

CREATE OR REPLACE FUNCTION public.record_razorpay_payment_failure(p_owner_id uuid, p_plan_code text, p_provider_subscription_id text DEFAULT NULL::text, p_provider_invoice_id text DEFAULT NULL::text, p_provider_payment_id text DEFAULT NULL::text, p_amount_minor integer DEFAULT 0, p_currency_code text DEFAULT 'INR'::text, p_failure_code text DEFAULT 'PAYMENT_FAILED'::text, p_failure_reason text DEFAULT 'Payment failed or was not completed.'::text, p_actor_type text DEFAULT 'SYSTEM'::text, p_actor_id text DEFAULT 'billing-checkout'::text, p_metadata jsonb DEFAULT '{}'::jsonb)
 RETURNS TABLE(transaction_id uuid, owner_id uuid, payment_status text)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
#variable_conflict use_column
DECLARE
    v_is_test BOOLEAN := TRUE;
    v_env_name TEXT := 'production';
    v_tx_id UUID := NULL;
    v_tx_owner UUID := NULL;
    v_tx_status TEXT := NULL;
    v_tx_is_test BOOLEAN := NULL;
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
    v_meta_mode TEXT := NULLIF(pg_catalog.lower(pg_catalog.btrim(COALESCE(p_metadata->>'billing_mode', ''))), '');
BEGIN
    SELECT rt.is_test_mode, rt.environment_name
    INTO v_is_test, v_env_name
    FROM public.assert_billing_runtime_mode('LIFECYCLE', v_meta_mode) AS rt;

    IF NOT EXISTS (SELECT 1 FROM auth.users AS u WHERE u.id = p_owner_id) THEN
        RAISE EXCEPTION 'OWNER_NOT_FOUND' USING ERRCODE = 'P0002';
    END IF;

    IF p_actor_type NOT IN ('SYSTEM', 'ADMIN', 'BILLING_WEBHOOK', 'MIGRATION') THEN
        RAISE EXCEPTION 'INVALID_ACTOR_TYPE' USING ERRCODE = '22023';
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_owner_id::text, 6102));

    IF EXISTS (
        SELECT 1
        FROM public.payment_transactions AS pt
        WHERE (
            pt.provider_payment_id = v_clean_pay
            OR pt.provider_subscription_id = v_clean_sub
            OR pt.provider_invoice_id = v_clean_inv
        )
        AND pt.is_test_mode IS DISTINCT FROM v_is_test
    ) THEN
        RAISE EXCEPTION 'PAYMENT_ENVIRONMENT_MISMATCH'
            USING ERRCODE = '42501';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM public.payment_transactions AS pt
        WHERE (
            pt.provider_payment_id = v_clean_pay
            OR pt.provider_subscription_id = v_clean_sub
            OR pt.provider_invoice_id = v_clean_inv
        )
        AND pt.owner_id IS DISTINCT FROM p_owner_id
    ) THEN
        RAISE EXCEPTION 'PAYMENT_IDENTITY_MISMATCH'
            USING ERRCODE = '42501';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM public.payment_transactions AS pt
        WHERE pt.provider_payment_id = v_clean_pay
          AND (
              (v_clean_sub IS NOT NULL
               AND pt.provider_subscription_id IS NOT NULL
               AND pt.provider_subscription_id <> v_clean_sub)
              OR
              (v_clean_inv IS NOT NULL
               AND pt.provider_invoice_id IS NOT NULL
               AND pt.provider_invoice_id <> v_clean_inv)
          )
    ) THEN
        RAISE EXCEPTION 'PAYMENT_IDENTITY_MISMATCH'
            USING ERRCODE = '42501';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM public.user_subscriptions AS us
        WHERE us.external_subscription_id = v_clean_sub
          AND us.billing_provider = 'RAZORPAY'
          AND (
              us.owner_id IS DISTINCT FROM p_owner_id
              OR us.is_test_subscription
                  IS DISTINCT FROM v_is_test
          )
    ) THEN
        RAISE EXCEPTION 'SUBSCRIPTION_IDENTITY_OR_MODE_MISMATCH'
            USING ERRCODE = '42501';
    END IF;


    -- 1. Deduplicate by exact provider_payment_id first
    IF v_clean_pay IS NOT NULL THEN
        SELECT pt.id, pt.owner_id, pt.status, pt.provider_subscription_id, pt.is_test_mode
        INTO v_tx_id, v_tx_owner, v_tx_status, v_tx_sub, v_tx_is_test
        FROM public.payment_transactions AS pt
        WHERE pt.provider_payment_id = v_clean_pay
        FOR UPDATE;
        IF FOUND THEN
            IF v_tx_is_test IS DISTINCT FROM v_is_test THEN
                RAISE EXCEPTION 'PAYMENT_ENVIRONMENT_MISMATCH'
                    USING ERRCODE = '42501';
            END IF;

            IF v_tx_owner <> p_owner_id THEN
                RAISE EXCEPTION 'PAYMENT_REPLAY_DETECTED' USING ERRCODE = '42501';
            END IF;
            IF v_tx_status IN ('CAPTURED', 'PARTIALLY_REFUNDED', 'REFUNDED', 'DISPUTED') THEN
                RETURN QUERY SELECT v_tx_id, p_owner_id, v_tx_status;
                RETURN;
            END IF;
            IF v_tx_status = 'FAILED' THEN
                UPDATE public.payment_transactions AS pt
                SET provider_subscription_id = COALESCE(pt.provider_subscription_id, v_clean_sub),
                    provider_invoice_id = COALESCE(pt.provider_invoice_id, v_clean_inv),
                    metadata = pt.metadata || COALESCE(p_metadata, '{}'::jsonb) || pg_catalog.jsonb_build_object('duplicate_failure_suppressed', TRUE),
                    updated_at = v_now
                WHERE pt.id = v_tx_id
                  AND pt.is_test_mode = v_is_test;

                IF v_clean_sub IS NOT NULL THEN
                    UPDATE public.payment_transactions AS pt
                    SET status = 'CANCELED',
                        metadata = pt.metadata || pg_catalog.jsonb_build_object(
                            'superseded_by_failed_transaction_id', v_tx_id,
                            'duplicate_failure_suppressed', TRUE
                        ),
                        updated_at = v_now
                    WHERE pt.owner_id = p_owner_id
                      AND pt.is_test_mode = v_is_test
                      AND pt.provider_subscription_id = v_clean_sub
                      AND pt.provider_payment_id IS NULL
                      AND pt.status IN ('CREATED', 'PENDING')
                      AND pt.id <> v_tx_id;
                END IF;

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

    -- 2. Bind to open CREATED/PENDING checkout row
    IF v_tx_id IS NULL AND v_clean_sub IS NOT NULL THEN
        SELECT pt.id, pt.provider_subscription_id
        INTO v_tx_id, v_tx_sub
        FROM public.payment_transactions AS pt
        WHERE pt.owner_id = p_owner_id
          AND pt.is_test_mode = v_is_test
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
          AND pt.is_test_mode = v_is_test
          AND pt.plan_code = v_safe_plan
          AND pt.provider_payment_id IS NULL
          AND pt.status IN ('CREATED', 'PENDING')
          AND pt.created_at >= v_now - INTERVAL '15 minutes'
        ORDER BY pt.created_at DESC
        LIMIT 1
        FOR UPDATE;
    END IF;

    -- 3. Reconcile concurrent browser/webhook failure callbacks
    IF v_tx_id IS NULL AND v_clean_sub IS NOT NULL THEN
        IF v_clean_pay IS NOT NULL THEN
            SELECT pt.id INTO v_tx_id
            FROM public.payment_transactions AS pt
            WHERE pt.owner_id = p_owner_id
              AND pt.is_test_mode = v_is_test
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
                WHERE pt.id = v_tx_id
                  AND pt.is_test_mode = v_is_test;
                RETURN QUERY SELECT v_tx_id, p_owner_id, 'FAILED'::TEXT;
                RETURN;
            END IF;
        ELSE
            SELECT pt.id INTO v_tx_id
            FROM public.payment_transactions AS pt
            WHERE pt.owner_id = p_owner_id
              AND pt.is_test_mode = v_is_test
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
                WHERE pt.id = v_tx_id
                  AND pt.is_test_mode = v_is_test;
                RETURN QUERY SELECT v_tx_id, p_owner_id, 'FAILED'::TEXT;
                RETURN;
            END IF;
        END IF;
    ELSIF v_tx_id IS NULL AND v_clean_sub IS NULL AND v_clean_pay IS NOT NULL THEN
        SELECT pt.id INTO v_tx_id
        FROM public.payment_transactions AS pt
        WHERE pt.owner_id = p_owner_id
          AND pt.is_test_mode = v_is_test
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
            WHERE pt.id = v_tx_id
              AND pt.is_test_mode = v_is_test;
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
            status = CASE
                WHEN pt.status IN ('CAPTURED', 'PARTIALLY_REFUNDED', 'REFUNDED', 'DISPUTED') THEN pt.status
                ELSE 'FAILED'
            END,
            failure_code = CASE
                WHEN pt.status IN ('CAPTURED', 'PARTIALLY_REFUNDED', 'REFUNDED', 'DISPUTED') THEN pt.failure_code
                ELSE pg_catalog.left(COALESCE(p_failure_code, 'PAYMENT_FAILED'), 80)
            END,
            failure_reason = CASE
                WHEN pt.status IN ('CAPTURED', 'PARTIALLY_REFUNDED', 'REFUNDED', 'DISPUTED') THEN pt.failure_reason
                ELSE pg_catalog.left(COALESCE(p_failure_reason, 'Payment failed.'), 300)
            END,
            metadata = pt.metadata || COALESCE(p_metadata, '{}'::jsonb),
            updated_at = v_now
        WHERE pt.id = v_tx_id
          AND pt.is_test_mode = v_is_test;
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
            v_is_test,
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
            'test_mode', v_is_test,
            'environment', v_env_name,
            'attempted_plan_code', v_safe_plan,
            'transaction_id', v_tx_id,
            'provider_subscription_id', v_resolved_sub,
            'provider_invoice_id', v_clean_inv,
            'provider_payment_id', v_clean_pay,
            'failure_code', pg_catalog.left(COALESCE(p_failure_code, 'PAYMENT_FAILED'), 80)
        )
    );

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
$function$;
