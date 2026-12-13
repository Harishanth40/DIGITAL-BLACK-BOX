REVOKE ALL ON FUNCTION
    public.expire_overdue_subscriptions(UUID)
FROM PUBLIC, anon, authenticated;

GRANT EXECUTE ON FUNCTION
    public.expire_overdue_subscriptions(UUID)
TO service_role;
