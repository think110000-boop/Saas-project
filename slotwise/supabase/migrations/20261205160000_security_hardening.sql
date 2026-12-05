-- Security hardening: least-privilege RPCs, invoker views, bounded booking/inventory flows.
begin;

-- New functions created by the migration owner must not inherit PostgreSQL's global PUBLIC EXECUTE default.
alter default privileges for role postgres revoke execute on functions from public, anon, authenticated;
alter default privileges for role postgres in schema public revoke execute on functions from public, anon, authenticated;
alter default privileges for role postgres in schema public revoke all on tables from anon, authenticated;
alter default privileges for role postgres in schema public revoke all on sequences from anon, authenticated;

-- Revoke historical blanket EXECUTE grants; re-grant only the application RPCs below.
revoke execute on all functions in schema public from public, anon, authenticated;

-- Harden all existing SECURITY DEFINER routines against search_path shadowing.
alter function public.book_slot(uuid, timestamptz) set search_path = pg_catalog, public;
alter function public.cancel_pending_order(uuid) set search_path = pg_catalog, public;
alter function public.check_schedule() set search_path = pg_catalog, public;
alter function public.create_organization(text, text, text) set search_path = pg_catalog, public;
alter function public.enforce_booking() set search_path = pg_catalog, public;
alter function public.enforce_catalog() set search_path = pg_catalog, public;
alter function public.handle_new_user() set search_path = pg_catalog, public;
alter function public.is_org_role(uuid, text[]) set search_path = pg_catalog, public;
alter function public.limit_messages() set search_path = pg_catalog, public;
alter function public.log_change() set search_path = pg_catalog, public;
alter function public.org_role_of(uuid) set search_path = pg_catalog, public;
alter function public.revenue_summary(uuid) set search_path = pg_catalog, public;
alter function public.store_plan(uuid) set search_path = pg_catalog, public;
alter function public.taken_slots(uuid, timestamptz, timestamptz) set search_path = pg_catalog, public;
-- Also pin the search path of the non-definer trigger helpers.
alter function public.guard_member() set search_path = pg_catalog, public;
alter function public.forbid_mutation() set search_path = pg_catalog, public;

-- btree_gist is relocatable; keep extension objects out of the exposed public schema.
alter extension btree_gist set schema extensions;

-- Pending inventory reservations expire automatically if checkout is abandoned.
alter table public.orders add column if not exists expires_at timestamptz;
create index if not exists orders_pending_expiry_idx
  on public.orders (expires_at) where status = 'pending';

-- Backfill existing legacy pending rows with a conservative expiry window.
update public.orders
   set expires_at = created_at + interval '45 minutes'
 where status = 'pending' and expires_at is null;

-- Serialize per-account and per-store quota checks so concurrent requests cannot race plan limits.
create or replace function public.create_organization(p_name text, p_slug text, p_currency text)
returns uuid
language plpgsql
security definer
set search_path = pg_catalog, public
as $function$
declare
  uid uuid := auth.uid();
  organization_id uuid;
begin
  if uid is null then raise exception 'AUTH_REQUIRED'; end if;
  perform pg_advisory_xact_lock(hashtextextended(uid::text, 99301));
  if (select count(*) from public.org_members where user_id = uid and role = 'owner') >= 3 then
    raise exception 'INVALID: you can own at most 3 stores';
  end if;
  insert into public.organizations (name, slug, currency)
  values (p_name, p_slug, p_currency)
  returning id into organization_id;
  insert into public.org_members (org_id, user_id, role)
  values (organization_id, uid, 'owner');
  insert into public.subscriptions (org_id) values (organization_id);
  return organization_id;
end;
$function$;

create or replace function public.enforce_booking()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public
as $function$
declare
  plan public.plan_tier;
  booking_limit integer;
  current_count integer;
begin
  perform pg_advisory_xact_lock(hashtextextended(new.org_id::text, 99302));
  plan := public.store_plan(new.org_id);
  booking_limit := case plan when 'starter' then 50 when 'pro' then 1000 end;
  if booking_limit is not null then
    select count(*) into current_count
    from public.bookings
    where org_id = new.org_id and created_at >= date_trunc('month', now());
    if current_count >= booking_limit then
      raise exception 'PLAN_LIMIT: your % plan allows % bookings per month', plan, booking_limit;
    end if;
  end if;
  return new;
end;
$function$;

create or replace function public.enforce_catalog()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public
as $function$
declare
  plan public.plan_tier;
  item_limit integer;
  current_count integer;
begin
  if tg_op = 'UPDATE' and not ((not old.is_active and new.is_active) or (old.is_archived and not new.is_archived)) then
    return new;
  end if;
  perform pg_advisory_xact_lock(hashtextextended(new.org_id::text, 99302));
  plan := public.store_plan(new.org_id);
  if tg_table_name = 'products' then
    item_limit := case plan when 'starter' then 20 when 'pro' then 500 end;
    if item_limit is not null then
      select count(*) into current_count
      from public.products
      where org_id = new.org_id and not is_archived and id <> new.id;
      if current_count >= item_limit then
        raise exception 'PLAN_LIMIT: your % plan allows % products', plan, item_limit;
      end if;
    end if;
  end if;
  return new;
end;
$function$;

-- Server-only inventory reservation. The browser-facing user JWT can no longer call this.
drop function if exists public.check_and_reserve_inventory(uuid, jsonb);
create function public.check_and_reserve_inventory(p_org uuid, p_items jsonb, p_user uuid)
returns uuid
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
declare
  order_id uuid;
  currency_code char(3);
  v_total_cents bigint := 0;
  total_quantity integer := 0;
  line_count integer := 0;
  item record;
  unit_price integer;
begin
  if auth.role() is distinct from 'service_role' then
    raise exception 'FORBIDDEN: checkout must be started by the trusted server';
  end if;
  if p_user is null then raise exception 'AUTH_REQUIRED'; end if;
  if p_items is null then
    raise exception 'INVALID: cart must contain between 1 and 20 lines';
  end if;
  if jsonb_typeof(p_items) <> 'array' then
    raise exception 'INVALID: cart must contain between 1 and 20 lines';
  end if;
  if jsonb_array_length(p_items) < 1 or jsonb_array_length(p_items) > 20 then
    raise exception 'INVALID: cart must contain between 1 and 20 lines';
  end if;
  if exists (
    select 1 from jsonb_array_elements(p_items) e
    where jsonb_typeof(e) <> 'object'
       or coalesce(e ->> 'product_id', '') !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
       or coalesce(e ->> 'qty', '') !~ '^[0-9]{1,2}$'
  ) then
    raise exception 'INVALID: cart item is malformed';
  end if;

  select currency into currency_code
  from public.organizations
  where id = p_org and not is_archived;
  if currency_code is null then raise exception 'NOT_FOUND: store unavailable'; end if;

  select coalesce(sum((e ->> 'qty')::integer), 0)::integer
    into total_quantity
  from jsonb_array_elements(p_items) e;
  if total_quantity < 1 or total_quantity > 20 then
    raise exception 'INVALID: total quantity must be between 1 and 20';
  end if;

  insert into public.orders (org_id, user_id, total_cents, currency, expires_at)
  values (p_org, p_user, 0, currency_code, now() + interval '35 minutes')
  returning id into order_id;

  for item in
    select (e ->> 'product_id')::uuid as product_id,
           sum((e ->> 'qty')::integer)::integer as qty
    from jsonb_array_elements(p_items) e
    group by 1 order by 1
  loop
    if item.qty < 1 or item.qty > 20 then
      raise exception 'INVALID: quantity must be between 1 and 20';
    end if;

    update public.products
       set stock_count = stock_count - item.qty
     where id = item.product_id
       and org_id = p_org
       and is_active
       and not is_archived
       and stock_count >= item.qty
     returning amount_cents into unit_price;

    if not found then
      raise exception 'OUT_OF_STOCK: an item is unavailable or sold out';
    end if;

    insert into public.order_items (order_id, product_id, quantity, unit_cents)
    values (order_id, item.product_id, item.qty, unit_price);

    v_total_cents := v_total_cents + (unit_price::bigint * item.qty);
    line_count := line_count + 1;
    if v_total_cents > 2147483647 then
      raise exception 'INVALID: cart total exceeds the supported payment limit';
    end if;
  end loop;

  if line_count = 0 then raise exception 'INVALID: empty cart'; end if;
  update public.orders set total_cents = v_total_cents::integer where id = order_id;
  return order_id;
end;
$$;

-- Server-only Mimi quota. The IP is HMAC-hashed in the application; raw IPs are never stored.
alter table public.mimi_usage add column if not exists ip_hash text;
create index if not exists mimi_usage_ip_created_idx on public.mimi_usage (ip_hash, created_at desc);
drop function if exists public.consume_mimi_quota();
create function public.consume_mimi_quota(p_user uuid, p_ip_hash text)
returns text
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
begin
  if auth.role() is distinct from 'service_role' then
    raise exception 'FORBIDDEN: quota must be checked by the trusted server';
  end if;
  if p_user is null or p_ip_hash is null or p_ip_hash !~ '^[0-9a-f]{64}$' then
    raise exception 'INVALID: quota identity is invalid';
  end if;

  perform pg_advisory_xact_lock(4815162342);
  if (select count(*) from public.mimi_usage where created_at > now() - interval '1 minute') >= 60 then
    return 'global_limit';
  end if;

  perform pg_advisory_xact_lock(hashtextextended(p_user::text, 4815162342));
  if (select count(*) from public.mimi_usage
      where user_id = p_user and created_at > now() - interval '1 hour') >= 20 then
    return 'user_limit';
  end if;

  perform pg_advisory_xact_lock(hashtextextended(p_ip_hash, 912734));
  if (select count(*) from public.mimi_usage
      where ip_hash = p_ip_hash and created_at > now() - interval '1 hour') >= 20 then
    return 'ip_limit';
  end if;

  insert into public.mimi_usage(user_id, ip_hash) values (p_user, p_ip_hash);
  return 'allowed';
end;
$$;

-- Booking horizon and per-account cap, enforced atomically in PostgreSQL.
create or replace function public.book_slot(p_resource uuid, p_start timestamptz)
returns uuid
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
declare
  resource_row public.resources%rowtype;
  uid uuid := auth.uid();
  booking_id uuid;
  upcoming_count integer;
begin
  if uid is null then raise exception 'AUTH_REQUIRED'; end if;
  select s.* into resource_row
    from public.resources s
    join public.organizations o on o.id = s.org_id
   where s.id = p_resource and s.is_active and not s.is_archived and not o.is_archived;
  if not found then raise exception 'NOT_FOUND: service unavailable'; end if;
  if p_start is null or p_start < now() or p_start > now() + interval '365 days' then
    raise exception 'INVALID: pick a time within the next year';
  end if;

  perform pg_advisory_xact_lock(hashtextextended(uid::text, 99303));
  select count(*) into upcoming_count
    from public.bookings b
   where b.user_id = uid and b.status <> 'canceled'
     and b.start_time > now() and not b.is_archived;
  if upcoming_count >= 20 then
    raise exception 'RATE_LIMIT: you have too many upcoming bookings';
  end if;

  insert into public.bookings
    (org_id, resource_id, user_id, customer_name, start_time, end_time, amount_cents)
  values
    (resource_row.org_id, resource_row.id, uid,
     (select coalesce(p.full_name, p.email) from public.profiles p where p.id = uid),
     p_start, p_start + make_interval(mins => resource_row.slot_minutes), resource_row.amount_cents)
  returning id into booking_id;
  return booking_id;
end;
$$;

-- Public availability reveals only busy time ranges for active public services and a bounded window.
create or replace function public.taken_slots(
  p_resource uuid, p_from timestamptz, p_to timestamptz
)
returns table (start_time timestamptz, end_time timestamptz)
language plpgsql
stable
security definer
set search_path = pg_catalog, public
as $$
begin
  if p_from is null or p_to is null or p_to <= p_from
     or p_from < now() - interval '1 day'
     or p_to > now() + interval '31 days'
     or p_to - p_from > interval '31 days' then
    raise exception 'INVALID: availability window must be within 31 days';
  end if;
  if not exists (
    select 1 from public.resources r
    join public.organizations o on o.id = r.org_id
    where r.id = p_resource and r.is_active and not r.is_archived and not o.is_archived
  ) then
    raise exception 'NOT_FOUND: service unavailable';
  end if;
  return query
    select b.start_time, b.end_time
    from public.bookings b
    where b.resource_id = p_resource and b.status <> 'canceled'
      and b.start_time < p_to and b.end_time > p_from;
end;
$$;

-- Server-owned payment cancellation remains idempotent and cannot be called by browser roles.
drop function if exists public.cancel_pending_order(uuid);

create or replace function public.cancel_pending_order(p_order uuid, p_session_id text default null)
returns void
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
begin
  if auth.role() is distinct from 'service_role' then
    raise exception 'FORBIDDEN: order cancellation is server-only';
  end if;
  update public.orders set status = 'canceled'
   where id = p_order and status = 'pending'
     and (p_session_id is null or stripe_session_id = p_session_id);
  if found then
    update public.products p
       set stock_count = p.stock_count + i.quantity
      from public.order_items i
     where i.order_id = p_order and p.id = i.product_id;
  end if;
end;
$$;

-- Narrow admin order projection; raw payment identifiers are never selectable by browser roles.
create or replace function public.admin_orders(p_org uuid)
returns table (
  id uuid, status public.order_status, total_cents integer,
  currency character(3), created_at timestamptz
)
language sql
stable
security definer
set search_path = pg_catalog, public
as $$
  select o.id, o.status, o.total_cents, o.currency, o.created_at
  from public.orders o
  where o.org_id = p_org and not o.is_archived
    and public.is_org_role(p_org, 'owner', 'admin')
  order by o.created_at desc
  limit 50
$$;

-- Limited count for staff fulfillment view; no order-item rows or product identifiers are exposed.
create or replace function public.order_item_count(p_order uuid)
returns integer
language sql
stable
security definer
set search_path = pg_catalog, public
as $$
  select coalesce(count(i.id), 0)::integer
  from public.orders o
  left join public.order_items i on i.order_id = o.id
  where o.id = p_order and not o.is_archived
    and public.is_org_role(o.org_id, 'owner', 'admin', 'staff')
$$;

-- Assignments must point to a real member of the same organization.
create or replace function public.validate_booking_assignment()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
begin
  if new.assigned_to is not null and not exists (
    select 1 from public.org_members m
    where m.org_id = new.org_id and m.user_id = new.assigned_to
      and m.role in ('owner', 'admin', 'staff')
  ) then
    raise exception 'FORBIDDEN: assigned person must be a member of this store team';
  end if;
  return new;
end;
$$;
drop trigger if exists validate_booking_assignment on public.bookings;
create trigger validate_booking_assignment
before insert or update of org_id, assigned_to on public.bookings
for each row execute function public.validate_booking_assignment();

-- Views execute with caller privileges and therefore respect the underlying RLS policies.
create or replace view public.assigned_bookings with (security_invoker = true) as
  select b.id, b.org_id, b.resource_id, b.start_time, b.end_time, b.status, b.customer_name
  from public.bookings b
  where b.assigned_to = (select auth.uid()) and not b.is_archived;

create or replace view public.team with (security_invoker = true) as
  select m.org_id, m.user_id, m.role, p.email, p.full_name
  from public.org_members m
  join public.profiles p on p.id = m.user_id
  where public.is_org_role(m.org_id, 'owner', 'admin');

create or replace view public.order_fulfillment with (security_invoker = true) as
  select o.id, o.org_id, o.status, o.created_at,
         public.order_item_count(o.id) as item_count
  from public.orders o
  where public.is_org_role(o.org_id, 'owner', 'admin', 'staff') and not o.is_archived;

-- Tighten row-level policies to match the invoker views.
drop policy if exists booking_read on public.bookings;
create policy booking_read on public.bookings for select
using (
  user_id = (select auth.uid())
  or public.is_org_role(org_id, 'owner', 'admin')
  or (assigned_to = (select auth.uid()) and public.is_org_role(org_id, 'staff'))
);

drop policy if exists order_read on public.orders;
create policy order_read on public.orders for select
using (
  user_id = (select auth.uid())
  or public.is_org_role(org_id, 'owner', 'admin')
  or public.is_org_role(org_id, 'staff')
);

drop policy if exists profile_read_org_admin on public.profiles;
create policy profile_read_org_admin on public.profiles for select
using (
  exists (
    select 1 from public.org_members m
    where m.user_id = profiles.id
      and public.is_org_role(m.org_id, 'owner', 'admin')
  )
);

-- Remove broad row reads where narrow RPC/view projections are sufficient.
revoke select on public.orders from anon, authenticated;
grant select (id, org_id, status, created_at) on public.orders to authenticated;
revoke select on public.order_items from anon, authenticated;
revoke select on public.bookings from anon, authenticated;
grant select (id, org_id, resource_id, assigned_to, customer_name, start_time, end_time, amount_cents, status, is_archived, created_at)
  on public.bookings to authenticated;
revoke select on public.subscriptions from anon, authenticated;
grant select (org_id, plan, status) on public.subscriptions to authenticated;

grant select on public.assigned_bookings, public.team, public.order_fulfillment to authenticated;

-- Revoke PostgreSQL's implicit PUBLIC EXECUTE from functions created earlier in this migration too.
revoke execute on all functions in schema public from public, anon, authenticated;

-- Explicit function allowlist for API roles. Trigger functions are not directly callable by API users.
grant execute on function public.org_role_of(uuid) to authenticated;
grant execute on function public.is_org_role(uuid, text[]) to anon, authenticated;
grant execute on function public.create_organization(text, text, text) to authenticated;
grant execute on function public.book_slot(uuid, timestamptz) to authenticated;
grant execute on function public.taken_slots(uuid, timestamptz, timestamptz) to anon, authenticated;
grant execute on function public.revenue_summary(uuid) to authenticated;
grant execute on function public.admin_orders(uuid) to authenticated;
grant execute on function public.order_item_count(uuid) to authenticated;
grant execute on function public.check_and_reserve_inventory(uuid, jsonb, uuid) to service_role;
grant execute on function public.cancel_pending_order(uuid, text) to service_role;
grant execute on function public.consume_mimi_quota(uuid, text) to service_role;

-- Idempotency ledger for Shopify mandatory privacy and uninstall webhooks.
create table if not exists public.shopify_webhook_events (
  id text primary key,
  shop_domain text not null,
  topic text not null,
  received_at timestamptz not null default now()
);
alter table public.shopify_webhook_events enable row level security;
revoke all on public.shopify_webhook_events from public, anon, authenticated;
grant all on public.shopify_webhook_events to service_role;

commit;
