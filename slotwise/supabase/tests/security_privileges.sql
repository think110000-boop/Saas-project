begin;

select plan(57);

select ok(
  not has_column_privilege('authenticated', 'public.member_profiles', 'captcha_verified_at', 'INSERT'),
  'authenticated users cannot self-insert a CAPTCHA verification timestamp'
);
select ok(
  not has_column_privilege('authenticated', 'public.member_profiles', 'captcha_verified_at', 'UPDATE'),
  'authenticated users cannot update a CAPTCHA verification timestamp'
);
select ok(
  has_column_privilege('authenticated', 'public.member_profiles', 'full_name', 'INSERT'),
  'ordinary profile fields remain insertable by the profile owner'
);
select ok(
  not has_table_privilege('authenticated', 'public.mimi_usage', 'SELECT'),
  'Mimi quota ledger cannot be read by authenticated users'
);
select ok(
  not has_table_privilege('authenticated', 'public.mimi_usage', 'INSERT'),
  'Mimi quota ledger cannot be forged by authenticated users'
);
select ok(
  not has_table_privilege('anon', 'public.mimi_usage', 'SELECT'),
  'Mimi quota ledger cannot be read anonymously'
);
select ok(
  not has_function_privilege('authenticated', 'public.cancel_pending_order(uuid, text)', 'EXECUTE'),
  'authenticated users cannot cancel arbitrary pending orders'
);
select ok(
  has_function_privilege('service_role', 'public.cancel_pending_order(uuid, text)', 'EXECUTE'),
  'only trusted server operations retain pending-order cancellation access'
);
select ok(
  not has_function_privilege('authenticated', 'public.consume_mimi_quota(uuid,text)', 'EXECUTE'),
  'clients cannot invoke the Mimi quota accounting function'
);
select ok(
  has_function_privilege('service_role', 'public.consume_mimi_quota(uuid,text)', 'EXECUTE'),
  'server role can reserve Mimi quota'
);
select ok(
  not has_function_privilege('authenticated', 'public.consume_stripe_quota(uuid,text)', 'EXECUTE'),
  'clients cannot invoke Stripe quota accounting'
);
select ok(
  has_function_privilege('service_role', 'public.consume_stripe_quota(uuid,text)', 'EXECUTE'),
  'server role can reserve Stripe quota'
);
select ok(
  not has_table_privilege('authenticated', 'public.shopify_connections', 'SELECT'),
  'Shopify credentials are not readable by browser sessions'
);
select ok(
  not has_table_privilege('authenticated', 'public.shopify_oauth_states', 'SELECT'),
  'Shopify OAuth replay state is server-only'
);
select ok(
  not has_table_privilege('authenticated', 'public.shopify_webhook_events', 'SELECT'),
  'Shopify webhook receipts are server-only'
);
select ok(
  not has_function_privilege('authenticated', 'public.process_shopify_webhook(text,text,text)', 'EXECUTE'),
  'clients cannot invoke Shopify webhook processing'
);
select ok(
  has_function_privilege('service_role', 'public.process_shopify_webhook(text,text,text)', 'EXECUTE'),
  'server role can process verified Shopify webhooks'
);
select ok(
  not exists (
    select 1
    from pg_class c
    join pg_namespace n on n.oid = c.relnamespace
    where n.nspname = 'public'
      and c.relkind = 'v'
      and c.relname in ('assigned_bookings', 'order_fulfillment', 'team')
  ),
  'legacy security-definer views are absent after the no-admin migration'
);
select ok(
  exists (
    select 1
    from pg_constraint
    where conrelid = 'public.org_members'::regclass
      and conname = 'org_members_demo_roles_only'
      and pg_get_constraintdef(oid) not ilike '%admin%'
      and pg_get_constraintdef(oid) not ilike '%staff%'
  ),
  'database membership constraint excludes platform admin and staff roles'
);
select ok(
  (select relrowsecurity from pg_class where oid = 'public.mimi_usage'::regclass),
  'Mimi quota ledger has row-level security enabled'
);
select ok(
  (select relrowsecurity from pg_class where oid = 'public.stripe_api_usage'::regclass),
  'Stripe quota ledger has row-level security enabled'
);
select ok(
  (select relrowsecurity from pg_class where oid = 'public.shopify_oauth_states'::regclass),
  'Shopify OAuth state has row-level security enabled'
);
select ok(
  (select relrowsecurity from pg_class where oid = 'public.shopify_webhook_events'::regclass),
  'Shopify webhook receipts have row-level security enabled'
);
select ok(
  not has_table_privilege('authenticated', 'public.stripe_api_usage', 'SELECT'),
  'authenticated users cannot read Stripe quota counters'
);
select ok(
  not has_table_privilege('authenticated', 'public.auth_login_attempts', 'SELECT'),
  'authenticated users cannot read login lockout state'
);
select ok(
  has_table_privilege('service_role', 'public.shopify_connections', 'SELECT'),
  'trusted server role can access encrypted Shopify connections'
);


select ok(
  not has_table_privilege('authenticated', 'public.org_members', 'INSERT'),
  'authenticated users cannot create or promote organization memberships'
);
select ok(
  not has_table_privilege('authenticated', 'public.org_members', 'UPDATE'),
  'authenticated users cannot alter organization membership roles'
);
select ok(
  not has_table_privilege('authenticated', 'public.org_members', 'DELETE'),
  'authenticated users cannot remove organization memberships'
);
select ok(
  not has_function_privilege('authenticated', 'public.check_and_reserve_inventory(uuid,jsonb,uuid)', 'EXECUTE'),
  'browser sessions cannot reserve inventory or create payment orders directly'
);
select ok(
  has_function_privilege('service_role', 'public.check_and_reserve_inventory(uuid,jsonb,uuid)', 'EXECUTE'),
  'only the trusted server can reserve inventory for checkout'
);
select ok(
  not exists (
    select 1 from pg_policies
    where schemaname = 'public'
      and (coalesce(qual, '') || ' ' || coalesce(with_check, '')) ~* '(^|[^a-z])(admin|staff)([^a-z]|$)'
  ),
  'authorization policies do not recognize admin or staff memberships'
);

select ok(
  not has_function_privilege('authenticated', 'public.auth_login_release(text)', 'EXECUTE'),
  'browser sessions cannot release or manipulate login lockout reservations'
);
select ok(
  has_function_privilege('service_role', 'public.auth_login_release(text)', 'EXECUTE'),
  'only trusted server code can release login reservations'
);
select is(
  (select locked from public.auth_login_reserve(repeat('a', 64))),
  false,
  'first login attempt is reserved'
);
select is(
  (select in_flight_count from public.auth_login_attempts where email_hash = repeat('a', 64)),
  1,
  'login reservation increments only the in-flight counter'
);
select public.auth_login_release(repeat('a', 64));
select is(
  (select in_flight_count from public.auth_login_attempts where email_hash = repeat('a', 64)),
  0,
  'provider errors release their in-flight reservation'
);
select is(
  (select failed_count from public.auth_login_attempts where email_hash = repeat('a', 64)),
  0,
  'provider errors do not count as failed passwords'
);
select is((select locked from public.auth_login_reserve(repeat('b', 64))), false, 'first concurrent attempt is allowed');
select is((select locked from public.auth_login_reserve(repeat('b', 64))), false, 'second concurrent attempt is allowed');
select is((select locked from public.auth_login_reserve(repeat('b', 64))), false, 'third concurrent attempt is allowed');
select is((select locked from public.auth_login_reserve(repeat('b', 64))), true, 'a fourth concurrent attempt is denied');

select public.auth_login_failure(repeat('b', 64));
select public.auth_login_failure(repeat('b', 64));
select public.auth_login_failure(repeat('b', 64));
select ok(
  (select failed_count = 3 and locked_until > now()
   from public.auth_login_attempts where email_hash = repeat('b', 64)),
  'three rejected credentials trigger the temporary lockout'
);

select ok(
  not exists (
    select 1 from pg_policies
    where schemaname = 'public' and tablename = 'profiles'
      and policyname = 'profile_read_org_admin'
  ),
  'no cross-tenant admin profile reader remains'
);

select ok(
  not exists (select 1 from pg_proc p join pg_namespace n on n.oid = p.pronamespace
              where n.nspname = 'public' and p.proname = 'admin_orders'),
  'legacy admin order RPC is absent'
);
select ok(
  not exists (select 1 from pg_proc p join pg_namespace n on n.oid = p.pronamespace
              where n.nspname = 'public' and p.proname = 'validate_booking_assignment'),
  'legacy staff assignment trigger function is absent'
);

select ok(not has_function_privilege('authenticated', 'public.auth_login_reserve(text)', 'EXECUTE'),
  'browser sessions cannot reserve login attempts');
select ok(not has_function_privilege('authenticated', 'public.auth_login_failure(text)', 'EXECUTE'),
  'browser sessions cannot record login failures');
select ok(not has_function_privilege('authenticated', 'public.auth_login_clear(text)', 'EXECUTE'),
  'browser sessions cannot clear login lockouts');
select ok(has_function_privilege('service_role', 'public.auth_login_reserve(text)', 'EXECUTE'),
  'trusted server can reserve login attempts');
select ok(has_function_privilege('service_role', 'public.auth_login_failure(text)', 'EXECUTE'),
  'trusted server can record login failures');
select ok(has_function_privilege('service_role', 'public.auth_login_clear(text)', 'EXECUTE'),
  'trusted server can clear lockouts after successful authentication');
select ok(not has_table_privilege('authenticated', 'public.auth_login_attempts', 'INSERT'),
  'browser sessions cannot forge login lockout state');
select ok(not has_table_privilege('authenticated', 'public.auth_login_attempts', 'UPDATE'),
  'browser sessions cannot alter login lockout state');
select ok(not has_table_privilege('authenticated', 'public.auth_login_attempts', 'DELETE'),
  'browser sessions cannot delete login lockout state');
select ok(not has_table_privilege('anon', 'public.auth_login_attempts', 'SELECT'),
  'anonymous sessions cannot read login lockout state');

select ok(
  to_regprocedure('public.cancel_pending_order(uuid)') is null,
  'the unbound legacy cancellation overload is removed'
);

select * from finish();
rollback;
