
-- Phase 6D: Payment activation RPC access hardening

REVOKE ALL ON FUNCTION
public.verify_and_activate_razorpay_payment(
    UUID,
    TEXT, TEXT, TEXT, TEXT, TEXT,
    INTEGER, TEXT,
    BOOLEAN, BOOLEAN,
    TIMESTAMPTZ, TIMESTAMPTZ, TIMESTAMPTZ,
    TEXT, TEXT, JSONB
)
FROM PUBLIC, anon, authenticated;

GRANT EXECUTE ON FUNCTION
public.verify_and_activate_razorpay_payment(
    UUID,
    TEXT, TEXT, TEXT, TEXT, TEXT,
    INTEGER, TEXT,
    BOOLEAN, BOOLEAN,
    TIMESTAMPTZ, TIMESTAMPTZ, TIMESTAMPTZ,
    TEXT, TEXT, JSONB
)
TO service_role;
