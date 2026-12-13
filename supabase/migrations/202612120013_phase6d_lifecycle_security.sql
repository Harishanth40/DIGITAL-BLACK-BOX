-- Phase 6D: Billing lifecycle security hardening
-- Migration 0013
-- Checkout finalization mode isolation.
-- Direct cancellation and snapshot mode isolation.
-- Superseded subscription historical mode verification.

CREATE OR REPLACE FUNCTION public.finalize_razorpay_checkout_slot(p_transaction_id uuid, p_owner_id uuid, p_provider_subscription_id text DEFAULT NULL::text, p_failed boolean DEFAULT false, p_failure_code text DEFAULT ''::text, p_failure_reason text DEFAULT ''::text, p_metadata jsonb DEFAULT '{}'::jsonb)
 RETURNS TABLE(transaction_id uuid, status text, provider_subscription_id text)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
#variable_conflict use_column
DECLARE
    v_is_test BOOLEAN := TRUE;
    v_env_name TEXT := 'production';
    v_plan_code TEXT := NULL;
    v_amount INTEGER := 0;
    v_sub_plan_code TEXT := NULL;
    v_sub_status TEXT := NULL;
    v_now TIMESTAMPTZ := pg_catalog.now();
    v_clean_sub TEXT := NULLIF(pg_catalog.btrim(COALESCE(p_provider_subscription_id, '')), '');
    v_meta_mode TEXT := NULLIF(pg_catalog.lower(pg_catalog.btrim(COALESCE(p_metadata->>'billing_mode', ''))), '');
BEGIN
    SELECT rt.is_test_mode, rt.environment_name
    INTO v_is_test, v_env_name
    FROM public.assert_billing_runtime_mode('LIFECYCLE', v_meta_mode) AS rt;

    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_owner_id::text, 6201));

    SELECT pt.plan_code, pt.amount_minor
    INTO v_plan_code, v_amount
    FROM public.payment_transactions AS pt
    WHERE pt.id = p_transaction_id
      AND pt.owner_id = p_owner_id
      AND pt.status = 'PENDING'
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'CHECKOUT_RESERVATION_NOT_FOUND' USING ERRCODE = 'P0002';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM public.payment_transactions AS pt
        WHERE pt.id = p_transaction_id
          AND pt.is_test_mode IS DISTINCT FROM v_is_test
    ) THEN
        RAISE EXCEPTION 'PAYMENT_ENVIRONMENT_MISMATCH'
            USING ERRCODE = '42501';
    END IF;

    IF COALESCE(p_failed, FALSE) OR v_clean_sub IS NULL THEN
        UPDATE public.payment_transactions AS pt
        SET status = 'FAILED',
            failure_code = pg_catalog.left(COALESCE(NULLIF(p_failure_code, ''), 'RAZORPAY_CREATE_FAILED'), 80),
            failure_reason = pg_catalog.left(COALESCE(NULLIF(p_failure_reason, ''), 'Unable to create Razorpay subscription.'), 300),
            metadata = pt.metadata || COALESCE(p_metadata, '{}'::jsonb),
            updated_at = v_now
        WHERE pt.id = p_transaction_id;

        RETURN QUERY SELECT p_transaction_id, 'FAILED'::TEXT, NULL::TEXT;
        RETURN;
    END IF;

    IF v_clean_sub !~ '^sub_[A-Za-z0-9]{6,64}$' THEN
        RAISE EXCEPTION 'INVALID_PROVIDER_SUBSCRIPTION_ID'
            USING ERRCODE = '22023';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM public.payment_transactions AS pt
        WHERE pt.provider_subscription_id = v_clean_sub
          AND (
              pt.owner_id IS DISTINCT FROM p_owner_id
              OR pt.is_test_mode IS DISTINCT FROM v_is_test
          )
    ) OR EXISTS (
        SELECT 1
        FROM public.user_subscriptions AS us
        WHERE us.external_subscription_id = v_clean_sub
          AND (
              us.owner_id IS DISTINCT FROM p_owner_id
              OR us.is_test_subscription
                  IS DISTINCT FROM v_is_test
          )
    ) THEN
        RAISE EXCEPTION 'SUBSCRIPTION_IDENTITY_OR_MODE_MISMATCH'
            USING ERRCODE = '42501';
    END IF;

    UPDATE public.payment_transactions AS pt
    SET status = 'CREATED',
        provider_subscription_id = v_clean_sub,
        metadata = pt.metadata || COALESCE(p_metadata, '{}'::jsonb),
        updated_at = v_now
    WHERE pt.id = p_transaction_id;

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
        'SYSTEM',
        'billing-checkout',
        'CHECKOUT_SESSION_CREATED',
        v_sub_plan_code,
        v_plan_code,
        v_sub_status,
        'PENDING_PAYMENT',
        pg_catalog.jsonb_build_object(
            'provider', 'RAZORPAY',
            'test_mode', v_is_test,
            'environment', v_env_name,
            'transaction_id', p_transaction_id,
            'provider_subscription_id', v_clean_sub,
            'amount_minor', v_amount
        )
    );

    RETURN QUERY SELECT p_transaction_id, 'CREATED'::TEXT, v_clean_sub;
END;
$function$;

CREATE OR REPLACE FUNCTION public.schedule_razorpay_subscription_cancellation(p_owner_id uuid, p_provider_subscription_id text, p_provider_status text DEFAULT 'ACTIVE'::text, p_current_period_end timestamp with time zone DEFAULT NULL::timestamp with time zone, p_actor_id text DEFAULT 'billing-lifecycle'::text, p_metadata jsonb DEFAULT '{}'::jsonb)
 RETURNS TABLE(owner_id uuid, plan_code text, status text, provider_status text, cancel_at_period_end boolean, current_period_end timestamp with time zone, downgrade_target_plan_code text, already_scheduled boolean)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
#variable_conflict use_column
DECLARE
    v_is_test BOOLEAN := TRUE;
    v_env_name TEXT := 'production';
    v_now TIMESTAMPTZ := pg_catalog.now();
    v_sub_plan TEXT := NULL;
    v_sub_status TEXT := NULL;
    v_sub_beta BOOLEAN := FALSE;
    v_sub_provider TEXT := NULL;
    v_sub_ext_id TEXT := NULL;
    v_sub_prov_status TEXT := 'NONE';
    v_sub_end TIMESTAMPTZ := NULL;
    v_sub_cancel_end BOOLEAN := FALSE;
    v_eff_end TIMESTAMPTZ := NULL;
    v_clean_sub TEXT := pg_catalog.btrim(COALESCE(p_provider_subscription_id, ''));
    v_clean_prov TEXT := pg_catalog.upper(pg_catalog.btrim(COALESCE(p_provider_status, 'ACTIVE')));
    v_target_plan TEXT := 'FREE';
    v_new_status TEXT := 'ACTIVE';
    v_meta_mode TEXT := NULLIF(pg_catalog.lower(pg_catalog.btrim(COALESCE(p_metadata->>'billing_mode', ''))), '');
BEGIN
    SELECT rt.is_test_mode, rt.environment_name
    INTO v_is_test, v_env_name
    FROM public.assert_billing_runtime_mode('LIFECYCLE', v_meta_mode) AS rt;

    IF v_clean_prov NOT IN ('NONE', 'CREATED', 'AUTHENTICATED', 'ACTIVE', 'PENDING', 'HALTED', 'CANCELLED', 'COMPLETED', 'EXPIRED', 'PAUSED') THEN
        v_clean_prov := 'ACTIVE';
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_owner_id::text, 6102));

    SELECT
        us.plan_code,
        us.status,
        us.beta_grandfathered,
        us.billing_provider,
        us.external_subscription_id,
        us.provider_status,
        us.current_period_end,
        us.cancel_at_period_end
    INTO
        v_sub_plan,
        v_sub_status,
        v_sub_beta,
        v_sub_provider,
        v_sub_ext_id,
        v_sub_prov_status,
        v_sub_end,
        v_sub_cancel_end
    FROM public.user_subscriptions AS us
    WHERE us.owner_id = p_owner_id
    FOR UPDATE;

    IF NOT FOUND
       OR v_clean_sub = ''
       OR v_sub_provider IS DISTINCT FROM 'RAZORPAY'
       OR COALESCE(v_sub_ext_id, '') <> v_clean_sub THEN
        RAISE EXCEPTION 'NO_ACTIVE_PAID_SUBSCRIPTION' USING ERRCODE = 'P0002';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM public.user_subscriptions AS us
        WHERE us.owner_id = p_owner_id
          AND us.is_test_subscription
              IS DISTINCT FROM v_is_test
    ) THEN
        RAISE EXCEPTION 'SUBSCRIPTION_ENVIRONMENT_MISMATCH'
            USING ERRCODE = '42501';
    END IF;

    v_target_plan := CASE WHEN COALESCE(v_sub_beta, FALSE) THEN 'PRO' ELSE 'FREE' END;
    v_eff_end := COALESCE(p_current_period_end, v_sub_end);

    IF COALESCE(v_sub_cancel_end, FALSE) THEN
        RETURN QUERY SELECT
            p_owner_id,
            v_sub_plan,
            v_sub_status,
            v_sub_prov_status,
            TRUE,
            v_eff_end,
            v_target_plan,
            TRUE;
        RETURN;
    END IF;

    v_new_status := CASE
        WHEN v_clean_prov = 'CANCELLED' THEN 'CANCELED'
        ELSE v_sub_status
    END;

    UPDATE public.user_subscriptions AS us
    SET status = v_new_status,
        provider_status = v_clean_prov,
        current_period_end = COALESCE(v_eff_end, us.current_period_end),
        cancel_at_period_end = TRUE,
        canceled_at = COALESCE(us.canceled_at, v_now),
        next_billing_at = NULL,
        payment_retry_url = NULL,
        downgrade_target_plan_code = v_target_plan,
        last_billing_event_at = GREATEST(COALESCE(us.last_billing_event_at, v_now), v_now),
        updated_at = v_now
    WHERE us.owner_id = p_owner_id;

    INSERT INTO public.subscription_audit_logs (
        owner_id, actor_type, actor_id, action,
        previous_plan_code, new_plan_code, previous_status, new_status, metadata
    )
    VALUES (
        p_owner_id,
        'SYSTEM',
        pg_catalog.left(COALESCE(p_actor_id, 'billing-lifecycle'), 128),
        'SUBSCRIPTION_CANCEL_SCHEDULED',
        v_sub_plan,
        v_sub_plan,
        v_sub_status,
        v_new_status,
        COALESCE(p_metadata, '{}'::jsonb) || pg_catalog.jsonb_build_object(
            'provider_subscription_id', v_clean_sub,
            'access_until', v_eff_end,
            'downgrade_target_plan_code', v_target_plan,
            'test_mode', v_is_test
        )
    );

    PERFORM public.emit_billing_notification(
        p_owner_id,
        'cancel_sched:' || v_clean_sub,
        'CANCELLATION_SCHEDULED',
        'WARNING',
        'SUBSCRIPTION CANCELLATION SCHEDULED',
        'Auto-renewal is turned off for your ' || v_sub_plan || ' plan. Full paid features remain active until the end of your current paid billing period, with zero data deletion.',
        '/cloud/billing'
    );

    IF v_eff_end IS NULL OR v_eff_end <= v_now THEN
        PERFORM 1 FROM public.expire_overdue_subscriptions(p_owner_id);
        SELECT us.plan_code, us.status, us.provider_status, us.cancel_at_period_end, us.current_period_end, us.downgrade_target_plan_code
        INTO v_sub_plan, v_new_status, v_clean_prov, v_sub_cancel_end, v_eff_end, v_target_plan
        FROM public.user_subscriptions AS us
        WHERE us.owner_id = p_owner_id;
        RETURN QUERY SELECT
            p_owner_id, v_sub_plan, v_new_status, v_clean_prov, v_sub_cancel_end, v_eff_end, v_target_plan, FALSE;
        RETURN;
    END IF;

    RETURN QUERY SELECT
        p_owner_id,
        v_sub_plan,
        v_new_status,
        v_clean_prov,
        TRUE,
        v_eff_end,
        v_target_plan,
        FALSE;
END;
$function$;

CREATE OR REPLACE FUNCTION public.sync_razorpay_subscription_snapshot(p_owner_id uuid, p_provider_subscription_id text, p_provider_status text, p_current_period_start timestamp with time zone DEFAULT NULL::timestamp with time zone, p_current_period_end timestamp with time zone DEFAULT NULL::timestamp with time zone, p_next_billing_at timestamp with time zone DEFAULT NULL::timestamp with time zone, p_payment_retry_url text DEFAULT NULL::text, p_has_scheduled_cancel boolean DEFAULT false)
 RETURNS TABLE(owner_id uuid, plan_code text, status text, provider_status text, current_period_end timestamp with time zone, next_billing_at timestamp with time zone, reconciled_at timestamp with time zone)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
#variable_conflict use_column
DECLARE
    v_is_test BOOLEAN := TRUE;
    v_env_name TEXT := 'production';
    v_now TIMESTAMPTZ := pg_catalog.now();
    v_clean_sub TEXT := pg_catalog.btrim(COALESCE(p_provider_subscription_id, ''));
    v_clean_prov TEXT := pg_catalog.upper(pg_catalog.btrim(COALESCE(p_provider_status, 'ACTIVE')));
    v_safe_retry_url TEXT := public.sanitize_razorpay_hosted_url(p_payment_retry_url);
    v_sub_plan TEXT := NULL;
    v_sub_status TEXT := NULL;
    v_sub_ext TEXT := NULL;
    v_sub_end TIMESTAMPTZ := NULL;
    v_sub_cancel BOOLEAN := FALSE;
    v_new_status TEXT := NULL;
    v_new_end TIMESTAMPTZ := NULL;
    v_new_next TIMESTAMPTZ := NULL;
BEGIN
    SELECT rt.is_test_mode, rt.environment_name
    INTO v_is_test, v_env_name
    FROM public.assert_billing_runtime_mode('LIFECYCLE', NULL) AS rt;

    IF v_clean_prov NOT IN ('NONE', 'CREATED', 'AUTHENTICATED', 'ACTIVE', 'PENDING', 'HALTED', 'CANCELLED', 'COMPLETED', 'EXPIRED', 'PAUSED') THEN
        v_clean_prov := 'ACTIVE';
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_owner_id::text, 6102));

    SELECT us.plan_code, us.status, us.external_subscription_id, us.current_period_end, us.cancel_at_period_end
    INTO v_sub_plan, v_sub_status, v_sub_ext, v_sub_end, v_sub_cancel
    FROM public.user_subscriptions AS us
    WHERE us.owner_id = p_owner_id
    FOR UPDATE;

    IF NOT FOUND
       OR v_clean_sub = ''
       OR COALESCE(v_sub_ext, '') <> v_clean_sub THEN
        RETURN QUERY
        SELECT us.owner_id, us.plan_code, us.status, us.provider_status, us.current_period_end, us.next_billing_at, v_now
        FROM public.user_subscriptions AS us
        WHERE us.owner_id = p_owner_id;
        RETURN;
    END IF;

    IF EXISTS (
        SELECT 1
        FROM public.user_subscriptions AS us
        WHERE us.owner_id = p_owner_id
          AND (
              us.billing_provider IS DISTINCT FROM 'RAZORPAY'
              OR us.is_test_subscription
                  IS DISTINCT FROM v_is_test
          )
    ) THEN
        RAISE EXCEPTION 'SUBSCRIPTION_IDENTITY_OR_MODE_MISMATCH'
            USING ERRCODE = '42501';
    END IF;

    v_new_end := v_sub_end;

    IF v_clean_prov IN ('PENDING', 'HALTED') THEN
        v_new_status := 'PAST_DUE';
        v_new_next := CASE WHEN v_clean_prov = 'PENDING' THEN p_next_billing_at ELSE NULL END;
    ELSIF v_clean_prov IN ('CANCELLED', 'COMPLETED', 'EXPIRED') THEN
        v_new_status := 'CANCELED';
        v_new_next := NULL;
        v_sub_cancel := TRUE;
    ELSE
        v_new_status := v_sub_status;
        v_sub_cancel := v_sub_cancel OR COALESCE(p_has_scheduled_cancel, FALSE);
        v_new_next := CASE WHEN v_sub_cancel THEN NULL ELSE COALESCE(p_next_billing_at, v_new_end) END;
    END IF;

    UPDATE public.user_subscriptions AS us
    SET status = v_new_status,
        provider_status = v_clean_prov,
        current_period_start = COALESCE(us.current_period_start, p_current_period_start),
        current_period_end = v_new_end,
        next_billing_at = v_new_next,
        cancel_at_period_end = v_sub_cancel,
        payment_retry_url = CASE
            WHEN v_clean_prov IN ('PENDING', 'HALTED') THEN COALESCE(v_safe_retry_url, us.payment_retry_url)
            ELSE NULL
        END,
        last_reconciled_at = v_now,
        updated_at = v_now
    WHERE us.owner_id = p_owner_id;

    PERFORM 1 FROM public.expire_overdue_subscriptions(p_owner_id);

    RETURN QUERY
    SELECT us.owner_id, us.plan_code, us.status, us.provider_status, us.current_period_end, us.next_billing_at, v_now
    FROM public.user_subscriptions AS us
    WHERE us.owner_id = p_owner_id;
END;
$function$;

CREATE OR REPLACE FUNCTION public.mark_superseded_subscription_canceled(p_owner_id uuid, p_superseded_subscription_id text, p_canceled boolean DEFAULT true, p_note text DEFAULT ''::text)
 RETURNS TABLE(owner_id uuid, superseded_subscription_id text, superseded_cancel_status text)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
#variable_conflict use_column
DECLARE
    v_is_test BOOLEAN := TRUE;
    v_env_name TEXT := 'production';
    v_now TIMESTAMPTZ := pg_catalog.now();
    v_cur_sup TEXT := NULL;
    v_cur_st TEXT := 'NONE';
    v_cur_plan TEXT := NULL;
    v_cur_status TEXT := NULL;
    v_clean_sub TEXT := pg_catalog.btrim(COALESCE(p_superseded_subscription_id, ''));
    v_next_st TEXT := CASE WHEN COALESCE(p_canceled, FALSE) THEN 'CANCELED' ELSE 'RETRY_PENDING' END;
BEGIN
    SELECT rt.is_test_mode, rt.environment_name
    INTO v_is_test, v_env_name
    FROM public.assert_billing_runtime_mode('LIFECYCLE', NULL) AS rt;

    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_owner_id::text, 6102));

    SELECT us.superseded_subscription_id, us.superseded_cancel_status, us.plan_code, us.status
    INTO v_cur_sup, v_cur_st, v_cur_plan, v_cur_status
    FROM public.user_subscriptions AS us
    WHERE us.owner_id = p_owner_id
    FOR UPDATE;

    IF NOT FOUND
       OR v_clean_sub = ''
       OR COALESCE(v_cur_sup, '') <> v_clean_sub THEN
        RETURN QUERY SELECT p_owner_id, v_clean_sub, COALESCE(v_cur_st, 'NONE');
        RETURN;
    END IF;

    IF EXISTS (
        SELECT 1
        FROM public.user_subscriptions AS us
        WHERE us.owner_id = p_owner_id
          AND us.external_subscription_id = v_clean_sub
    ) THEN
        RAISE EXCEPTION 'ACTIVE_SUBSCRIPTION_NOT_SUPERSEDED'
            USING ERRCODE = '42501';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM public.payment_transactions AS pt
        WHERE pt.owner_id = p_owner_id
          AND pt.provider_subscription_id = v_clean_sub
          AND pt.is_test_mode = v_is_test
    ) OR EXISTS (
        SELECT 1
        FROM public.payment_transactions AS pt
        WHERE pt.provider_subscription_id = v_clean_sub
          AND (
              pt.owner_id IS DISTINCT FROM p_owner_id
              OR pt.is_test_mode IS DISTINCT FROM v_is_test
          )
    ) THEN
        RAISE EXCEPTION 'SUPERSEDED_SUBSCRIPTION_MODE_UNVERIFIED'
            USING ERRCODE = '42501';
    END IF;

    -- Protect current paid subscription mode.
    IF EXISTS (
        SELECT 1
        FROM public.user_subscriptions AS us
        WHERE us.owner_id = p_owner_id
          AND us.billing_provider = 'RAZORPAY'
          AND us.external_subscription_id IS NOT NULL
          AND us.is_test_subscription
              IS DISTINCT FROM v_is_test
    ) THEN
        RAISE EXCEPTION 'SUBSCRIPTION_ENVIRONMENT_MISMATCH'
            USING ERRCODE = '42501';
    END IF;

    IF v_cur_st = 'CANCELED' THEN
        RETURN QUERY SELECT p_owner_id, v_clean_sub, 'CANCELED'::TEXT;
        RETURN;
    END IF;

    UPDATE public.user_subscriptions AS us
    SET superseded_cancel_status = v_next_st,
        updated_at = v_now
    WHERE us.owner_id = p_owner_id;

    IF v_next_st = 'CANCELED' THEN
        INSERT INTO public.subscription_audit_logs (
            owner_id, actor_type, actor_id, action,
            previous_plan_code, new_plan_code, previous_status, new_status, metadata
        )
        VALUES (
            p_owner_id,
            'SYSTEM',
            'superseded-cancel',
            'SUPERSEDED_SUBSCRIPTION_CANCELED',
            v_cur_plan,
            v_cur_plan,
            v_cur_status,
            v_cur_status,
            pg_catalog.jsonb_build_object(
                'superseded_subscription_id', v_clean_sub,
                'test_mode', v_is_test,
                'note', pg_catalog.left(COALESCE(p_note, ''), 240)
            )
        );
    ELSIF v_next_st = 'RETRY_PENDING' AND v_cur_st <> 'RETRY_PENDING' THEN
        INSERT INTO public.subscription_audit_logs (
            owner_id, actor_type, actor_id, action,
            previous_plan_code, new_plan_code, previous_status, new_status, metadata
        )
        VALUES (
            p_owner_id,
            'SYSTEM',
            'superseded-cancel',
            'SUPERSEDED_SUBSCRIPTION_CANCEL_RETRY_PENDING',
            v_cur_plan,
            v_cur_plan,
            v_cur_status,
            v_cur_status,
            pg_catalog.jsonb_build_object(
                'superseded_subscription_id', v_clean_sub,
                'test_mode', v_is_test,
                'note', pg_catalog.left(COALESCE(p_note, 'Transient Razorpay error; queued for automatic retry'), 240)
            )
        );
    END IF;

    RETURN QUERY SELECT p_owner_id, v_clean_sub, v_next_st;
END;
$function$;
