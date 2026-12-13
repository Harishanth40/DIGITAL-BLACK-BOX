CREATE OR REPLACE FUNCTION public.expire_overdue_subscriptions(p_owner_id uuid DEFAULT NULL::uuid)
 RETURNS TABLE(owner_id uuid, previous_plan_code text, new_plan_code text, new_status text)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
#variable_conflict use_column
DECLARE
    v_now TIMESTAMPTZ := pg_catalog.now();
    v_target_owner UUID;
    v_prev_plan TEXT;
    v_prev_status TEXT;
    v_prev_beta BOOLEAN;
    v_prev_ext_sub TEXT;
    v_prev_end TIMESTAMPTZ;
    v_prev_prov_status TEXT;
    v_prev_cancel_end BOOLEAN;
    v_new_plan TEXT;
    v_new_status TEXT;
    v_new_provider TEXT;
    v_audit_action TEXT;
    v_event_key TEXT;
    v_expiry_env TEXT;
    v_expiry_is_test BOOLEAN;
BEGIN
    SELECT brc.environment_name
    INTO v_expiry_env
    FROM public.billing_runtime_config AS brc
    WHERE brc.id = TRUE;

    IF NOT FOUND OR v_expiry_env IS NULL
       OR v_expiry_env NOT IN (
           'production', 'staging', 'development'
       )
    THEN
        RAISE EXCEPTION 'INVALID_BILLING_ENVIRONMENT'
            USING ERRCODE = '42501';
    END IF;

    v_expiry_is_test := v_expiry_env <> 'production';

    FOR v_target_owner IN
        SELECT us.owner_id
        FROM public.user_subscriptions AS us
        WHERE (p_owner_id IS NULL OR us.owner_id = p_owner_id)
          AND us.billing_provider = 'RAZORPAY'
          AND us.is_test_subscription = v_expiry_is_test
          AND us.plan_code IN ('PRO', 'BUSINESS')
          AND (
              us.current_period_end IS NULL
              OR (
                  us.current_period_end <= v_now
                  AND (
                      COALESCE(us.cancel_at_period_end, FALSE)
                      OR us.status <> 'ACTIVE'
                      OR us.provider_status <> 'ACTIVE'
                      OR us.current_period_end <= v_now - INTERVAL '24 hours'
                  )
              )
          )
    LOOP
        PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_target_owner::text, 6102));

        SELECT
            us.plan_code,
            us.status,
            us.beta_grandfathered,
            us.external_subscription_id,
            us.current_period_end,
            us.provider_status,
            us.cancel_at_period_end
        INTO
            v_prev_plan,
            v_prev_status,
            v_prev_beta,
            v_prev_ext_sub,
            v_prev_end,
            v_prev_prov_status,
            v_prev_cancel_end
        FROM public.user_subscriptions AS us
        WHERE us.owner_id = v_target_owner
          AND us.billing_provider = 'RAZORPAY'
          AND us.plan_code IN ('PRO', 'BUSINESS')
          AND us.is_test_subscription = v_expiry_is_test
        FOR UPDATE;

        IF NOT FOUND OR (v_prev_end IS NOT NULL AND v_prev_end > v_now) THEN
            CONTINUE;
        END IF;

        IF v_prev_end IS NOT NULL AND NOT (
            COALESCE(v_prev_cancel_end, FALSE)
            OR v_prev_status <> 'ACTIVE'
            OR v_prev_prov_status <> 'ACTIVE'
            OR v_prev_end <= v_now - INTERVAL '24 hours'
        ) THEN
            CONTINUE;
        END IF;

        IF COALESCE(v_prev_beta, FALSE) THEN
            v_new_plan := 'PRO';
            v_new_status := 'BETA_GRANDFATHERED';
            v_new_provider := 'BETA_COMPLIMENTARY';
            v_audit_action := 'SUBSCRIPTION_EXPIRED_BETA_RESTORED';
        ELSE
            v_new_plan := 'FREE';
            v_new_status := 'EXPIRED';
            v_new_provider := 'NONE';
            v_audit_action := 'SUBSCRIPTION_EXPIRED_DOWNGRADED_TO_FREE';
        END IF;

        UPDATE public.user_subscriptions AS us
        SET plan_code = v_new_plan,
            status = v_new_status,
            billing_provider = v_new_provider,
            external_subscription_id = NULL,
            provider_status = CASE
                WHEN v_prev_prov_status IN ('HALTED', 'CANCELLED', 'COMPLETED', 'EXPIRED') THEN v_prev_prov_status
                ELSE 'EXPIRED'
            END,
            next_billing_at = NULL,
            payment_retry_url = NULL,
            cancel_at_period_end = FALSE,
            downgrade_target_plan_code = NULL,
            is_test_subscription = FALSE,
            updated_at = v_now
        WHERE us.owner_id = v_target_owner;

        INSERT INTO public.subscription_audit_logs (
            owner_id, actor_type, actor_id, action,
            previous_plan_code, new_plan_code, previous_status, new_status, metadata
        )
        VALUES (
            v_target_owner,
            'SYSTEM',
            'expire_overdue_subscriptions',
            v_audit_action,
            v_prev_plan,
            v_new_plan,
            v_prev_status,
            v_new_status,
            pg_catalog.jsonb_build_object(
                'expired_subscription_id', v_prev_ext_sub,
                'expired_at', v_prev_end,
                'prior_provider_status', v_prev_prov_status,
                'data_preserved', TRUE
            )
        );

        v_event_key := 'expired:' || COALESCE(v_prev_ext_sub, v_target_owner::text) || ':' || pg_catalog.to_char(COALESCE(v_prev_end, v_now) AT TIME ZONE 'UTC', 'YYYYMMDDHH24');
        PERFORM public.emit_billing_notification(
            v_target_owner,
            v_event_key,
            'DOWNGRADED_TO_FREE',
            'WARNING',
            CASE
                WHEN COALESCE(v_prev_beta, FALSE) THEN 'PAID UPGRADE ENDED — COMPLIMENTARY BETA PRO RESTORED'
                ELSE 'SUBSCRIPTION EXPIRED — DOWNGRADED TO FREE PLAN'
            END,
            CASE
                WHEN COALESCE(v_prev_beta, FALSE) THEN 'Your paid upgrade billing period ended. Complimentary Closed Beta PRO access has been restored with zero data loss.'
                ELSE 'Your paid billing period ended and your account transitioned to FREE (1 active device, 3-day telemetry window). All existing devices, telemetry, and incidents are preserved safely.'
            END,
            '/cloud/billing'
        );

        RETURN QUERY SELECT v_target_owner, v_prev_plan, v_new_plan, v_new_status;
    END LOOP;
END;
$function$;
