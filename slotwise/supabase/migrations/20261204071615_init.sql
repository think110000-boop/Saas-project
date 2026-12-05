-- Layer 1: the database is the security boundary. The UI and server actions only make it pleasant.
create extension if not exists btree_gist;

create type org_role       as enum ('owner', 'admin', 'staff', 'customer');
create type plan_tier      as enum ('starter', 'pro', 'enterprise');
create type sub_status     as enum ('active', 'past_due', 'canceled');
create type booking_status as enum ('pending', 'confirmed', 'canceled');
create type order_status   as enum ('pending', 'paid', 'fulfilled', 'canceled', 'refunded');

-- ───────────── tables ─────────────
create table profiles (
  id uuid primary key references auth.users on delete cascade,
  email text not null,
  full_name text,
  created_at timestamptz not null default now()
);

create table organizations (
  id uuid primary key default gen_random_uuid(),
  slug text not null unique check (slug ~ '^[a-z0-9-]{3,40}$'),
  name text not null check (char_length(name) between 2 and 80),
  currency char(3) not null default 'USD' check (currency in ('USD', 'EUR', 'GBP', 'INR')),
  is_archived boolean not null default false,
  created_at timestamptz not null default now()
);

create table org_members (
  org_id uuid not null references organizations,
  user_id uuid not null references auth.users on delete cascade,
  role org_role not null,
  primary key (org_id, user_id)
);
create index on org_members (user_id);

create table subscriptions (  -- written only by the verified Stripe webhook (service role)
  org_id uuid primary key references organizations,
  plan plan_tier not null default 'starter',
  status sub_status not null default 'active',
  stripe_customer_id text,
  stripe_subscription_id text unique,
  updated_at timestamptz not null default now()
);

create table products (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references organizations,
  name text not null check (char_length(name) between 1 and 120),
  description text check (char_length(description) <= 500),
  amount_cents integer not null check (amount_cents >= 0),
  stock_count integer not null default 0 check (stock_count >= 0),
  is_active boolean not null default true,
  is_archived boolean not null default false,
  created_at timestamptz not null default now()
);
create index on products (org_id);

create table resources (  -- bookable services
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references organizations,
  name text not null check (char_length(name) between 1 and 120),
  description text check (char_length(description) <= 500),
  amount_cents integer not null check (amount_cents >= 0),
  slot_minutes integer not null default 60 check (slot_minutes between 15 and 480),
  is_active boolean not null default true,
  is_archived boolean not null default false,
  created_at timestamptz not null default now()
);
create index on resources (org_id);

create table orders (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references organizations,
  user_id uuid references auth.users on delete set null,
  status order_status not null default 'pending',
  total_cents integer not null check (total_cents >= 0),
  currency char(3) not null,
  stripe_session_id text unique,
  stripe_payment_intent text,
  is_archived boolean not null default false,
  created_at timestamptz not null default now()
);
create index on orders (org_id, created_at desc);
create index on orders (user_id);

create table order_items (
  id uuid primary key default gen_random_uuid(),
  order_id uuid not null references orders,
  product_id uuid not null references products,
  quantity integer not null check (quantity between 1 and 20),
  unit_cents integer not null check (unit_cents >= 0)
);
create index on order_items (order_id);

create table bookings (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references organizations,
  resource_id uuid not null references resources,
  user_id uuid references auth.users on delete set null,
  assigned_to uuid references auth.users on delete set null,
  customer_name text,
  start_time timestamptz not null,   -- always UTC; converted to local time only in the browser
  end_time timestamptz not null,
  status booking_status not null default 'pending',
  amount_cents integer not null check (amount_cents >= 0),
  is_archived boolean not null default false,
  created_at timestamptz not null default now(),
  check (end_time > start_time),
  -- Atomic double-booking prevention: the second concurrent transaction fails with 23P01.
  constraint no_double_booking exclude using gist
    (resource_id with =, tstzrange(start_time, end_time) with &&) where (status <> 'canceled')
);
create index on bookings (org_id, start_time desc);
create index on bookings (user_id);

create table audit_logs (
  id bigint generated always as identity primary key,
  org_id uuid,
  actor_id uuid,
  action text not null,
  entity text not null,
  entity_id text,
  old_data jsonb,
  new_data jsonb,
  created_at timestamptz not null default now()
);
create index on audit_logs (org_id, created_at desc);

create table stripe_events (id text primary key, received_at timestamptz not null default now());  -- webhook idempotency

-- ───────────── helpers ─────────────
create function org_role_of(p_org uuid) returns org_role
language sql stable security definer set search_path = public as $$
  select coalesce((select role from org_members where org_id = p_org and user_id = (select auth.uid())), 'customer'::org_role)
$$;

create function is_org_role(p_org uuid, variadic p_roles text[]) returns boolean
language sql stable security definer set search_path = public as $$
  select org_role_of(p_org)::text = any (p_roles)
$$;

create function handle_new_user() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  insert into profiles (id, email, full_name) values (new.id, new.email, new.raw_user_meta_data ->> 'full_name');
  return new;
end $$;
create trigger on_auth_user_created after insert on auth.users for each row execute function handle_new_user();

-- ───────────── role safety (anti privilege escalation) ─────────────
-- Fires for API callers only: inside SECURITY DEFINER RPCs and for the service role, current_user differs.
create function guard_member() returns trigger language plpgsql as $$
begin
  if current_user not in ('anon', 'authenticated') then
    return case when tg_op = 'DELETE' then old else new end;
  end if;
  if tg_op = 'INSERT' then
    if new.role = 'owner' then raise exception 'FORBIDDEN: owners are only created with the store'; end if;
    if new.user_id = auth.uid() then raise exception 'FORBIDDEN: you cannot add yourself'; end if;
    return new;
  elsif tg_op = 'UPDATE' then
    if new.org_id <> old.org_id or new.user_id <> old.user_id then raise exception 'FORBIDDEN: membership keys are immutable'; end if;
    if new.role is distinct from old.role then
      if old.user_id = auth.uid() then raise exception 'FORBIDDEN: you cannot change your own role'; end if;
      if old.role = 'owner' or new.role = 'owner' then raise exception 'FORBIDDEN: the owner role cannot be changed'; end if;
    end if;
    return new;
  end if;
  if old.role = 'owner' then raise exception 'FORBIDDEN: the owner cannot be removed'; end if;
  return old;
end $$;
create trigger guard_member before insert or update or delete on org_members for each row execute function guard_member();

-- ───────────── subscription gating: plan limits + grace-period read-only mode ─────────────
create function store_plan(p_org uuid) returns plan_tier
language plpgsql security definer set search_path = public as $$
declare s subscriptions%rowtype;
begin
  select * into s from subscriptions where org_id = p_org;
  if not found or s.status <> 'active' then
    raise exception 'READ_ONLY: store is read-only because billing is %', coalesce(s.status::text, 'missing');
  end if;
  return s.plan;
end $$;

create function enforce_catalog() returns trigger  -- products + resources: publishing needs an active plan
language plpgsql security definer set search_path = public as $$
declare p plan_tier; lim int; n int;
begin
  if tg_op = 'UPDATE' and not ((not old.is_active and new.is_active) or (old.is_archived and not new.is_archived)) then
    return new;  -- archiving / unpublishing / editing stays allowed in read-only mode
  end if;
  p := store_plan(new.org_id);
  if tg_table_name = 'products' then
    lim := case p when 'starter' then 20 when 'pro' then 500 end;
    if lim is not null then
      select count(*) into n from products where org_id = new.org_id and not is_archived and id <> new.id;
      if n >= lim then raise exception 'PLAN_LIMIT: your % plan allows % products', p, lim; end if;
    end if;
  end if;
  return new;
end $$;
create trigger products_plan  before insert or update of is_active, is_archived on products  for each row execute function enforce_catalog();
create trigger resources_plan before insert or update of is_active, is_archived on resources for each row execute function enforce_catalog();

create function enforce_booking() returns trigger
language plpgsql security definer set search_path = public as $$
declare p plan_tier; lim int; n int;
begin
  p := store_plan(new.org_id);
  lim := case p when 'starter' then 50 when 'pro' then 1000 end;
  if lim is not null then
    select count(*) into n from bookings where org_id = new.org_id and created_at >= date_trunc('month', now());
    if n >= lim then raise exception 'PLAN_LIMIT: your % plan allows % bookings per month', p, lim; end if;
  end if;
  return new;
end $$;
create trigger bookings_plan before insert on bookings for each row execute function enforce_booking();

-- ───────────── audit log (append-only for everyone) ─────────────
create function log_change() returns trigger
language plpgsql security definer set search_path = public as $$
declare r jsonb;
begin
  if tg_op = 'DELETE' then r := to_jsonb(old); else r := to_jsonb(new); end if;
  insert into audit_logs (org_id, actor_id, action, entity, entity_id, old_data, new_data)
  values ((r ->> 'org_id')::uuid, auth.uid(), tg_op, tg_table_name, coalesce(r ->> 'id', r ->> 'user_id'),
          case when tg_op <> 'INSERT' then to_jsonb(old) end,
          case when tg_op <> 'DELETE' then to_jsonb(new) end);
  return null;
end $$;
create trigger audit_products after update of amount_cents, is_active, is_archived on products for each row execute function log_change();
create trigger audit_orders   after update of status on orders   for each row execute function log_change();  -- refunds
create trigger audit_bookings after update of status on bookings for each row execute function log_change();
create trigger audit_members  after insert or update or delete on org_members for each row execute function log_change();

create function forbid_mutation() returns trigger language plpgsql as $$
begin raise exception 'audit_logs is append-only'; end $$;
create trigger audit_immutable   before update or delete on audit_logs for each row       execute function forbid_mutation();
create trigger audit_no_truncate before truncate         on audit_logs for each statement execute function forbid_mutation();

-- ───────────── RPCs (the only write path for customers) ─────────────
create function create_organization(p_name text, p_slug text, p_currency text) returns uuid
language plpgsql security definer set search_path = public as $$
declare oid uuid;
begin
  if auth.uid() is null then raise exception 'AUTH_REQUIRED'; end if;
  if (select count(*) from org_members where user_id = auth.uid() and role = 'owner') >= 3 then
    raise exception 'INVALID: you can own at most 3 stores';
  end if;
  insert into organizations (name, slug, currency) values (p_name, p_slug, p_currency) returning id into oid;
  insert into org_members (org_id, user_id, role) values (oid, auth.uid(), 'owner');
  insert into subscriptions (org_id) values (oid);
  return oid;
end $$;

create function check_and_reserve_inventory(p_org uuid, p_items jsonb) returns uuid
language plpgsql security definer set search_path = public as $$
declare uid uuid := auth.uid(); oid uuid; cur char(3); total integer := 0; cnt integer := 0; it record; price integer;
begin
  if uid is null then raise exception 'AUTH_REQUIRED'; end if;
  select currency into cur from organizations where id = p_org and not is_archived;
  if cur is null then raise exception 'NOT_FOUND: store unavailable'; end if;
  insert into orders (org_id, user_id, total_cents, currency) values (p_org, uid, 0, cur) returning id into oid;
  for it in
    select (e ->> 'product_id')::uuid as product_id, sum((e ->> 'qty')::int)::int as qty
    from jsonb_array_elements(p_items) e group by 1 order by 1   -- stable lock order avoids deadlocks
  loop
    if it.qty < 1 or it.qty > 20 then raise exception 'INVALID: quantity must be between 1 and 20'; end if;
    update products set stock_count = stock_count - it.qty
     where id = it.product_id and org_id = p_org and is_active and not is_archived and stock_count >= it.qty
     returning amount_cents into price;  -- price is read from the DB, never from the client
    if not found then raise exception 'OUT_OF_STOCK: an item is unavailable or sold out'; end if;
    insert into order_items (order_id, product_id, quantity, unit_cents) values (oid, it.product_id, it.qty, price);
    total := total + price * it.qty;
    cnt := cnt + 1;
  end loop;
  if cnt = 0 then raise exception 'INVALID: empty cart'; end if;
  update orders set total_cents = total where id = oid;
  return oid;
end $$;

create function cancel_pending_order(p_order uuid) returns void  -- service role only (Stripe "expired" webhook)
language plpgsql security definer set search_path = public as $$
begin
  update orders set status = 'canceled' where id = p_order and status = 'pending';
  if found then
    update products p set stock_count = p.stock_count + i.quantity
      from order_items i where i.order_id = p_order and p.id = i.product_id;
  end if;
end $$;

create function book_slot(p_resource uuid, p_start timestamptz) returns uuid
language plpgsql security definer set search_path = public as $$
declare res resources%rowtype; uid uuid := auth.uid(); bid uuid;
begin
  if uid is null then raise exception 'AUTH_REQUIRED'; end if;
  select s.* into res from resources s join organizations o on o.id = s.org_id
   where s.id = p_resource and s.is_active and not s.is_archived and not o.is_archived;
  if not found then raise exception 'NOT_FOUND: service unavailable'; end if;
  if p_start < now() then raise exception 'INVALID: start time is in the past'; end if;
  insert into bookings (org_id, resource_id, user_id, customer_name, start_time, end_time, amount_cents)
  values (res.org_id, res.id, uid, (select coalesce(full_name, email) from profiles where id = uid),
          p_start, p_start + make_interval(mins => res.slot_minutes), res.amount_cents)
  returning id into bid;  -- overlap => exclusion violation (23P01)
  return bid;
end $$;

create function taken_slots(p_resource uuid, p_from timestamptz, p_to timestamptz)
returns table (start_time timestamptz, end_time timestamptz)
language sql stable security definer set search_path = public as $$
  select b.start_time, b.end_time from bookings b
   where b.resource_id = p_resource and b.status <> 'canceled' and b.start_time < p_to and b.end_time > p_from
$$;

create function revenue_summary(p_org uuid) returns table (revenue_cents bigint, orders_paid bigint, bookings_active bigint)
language sql stable security definer set search_path = public as $$
  select coalesce(sum(total_cents) filter (where status in ('paid', 'fulfilled')), 0),
         count(*) filter (where status in ('paid', 'fulfilled')),
         (select count(*) from bookings b where b.org_id = p_org and b.status <> 'canceled')
    from orders where org_id = p_org and is_org_role(p_org, 'owner', 'admin')
$$;

-- ───────────── views (column-level secrecy for staff; they run with owner rights by design) ─────────────
create view order_fulfillment as   -- staff: status only, no money, no customers
  select o.id, o.org_id, o.status, o.created_at,
         (select coalesce(sum(quantity), 0)::int from order_items i where i.order_id = o.id) as item_count
    from orders o where is_org_role(o.org_id, 'owner', 'admin', 'staff') and not o.is_archived;

create view assigned_bookings as   -- staff: only bookings assigned to them, no prices
  select b.id, b.org_id, b.resource_id, b.start_time, b.end_time, b.status, b.customer_name
    from bookings b where b.assigned_to = (select auth.uid()) and not b.is_archived;

create view team as
  select m.org_id, m.user_id, m.role, p.email, p.full_name
    from org_members m join profiles p on p.id = m.user_id where is_org_role(m.org_id, 'owner', 'admin');

-- ───────────── row level security ─────────────
alter table profiles      enable row level security;
alter table organizations enable row level security;
alter table org_members   enable row level security;
alter table subscriptions enable row level security;
alter table products      enable row level security;
alter table resources     enable row level security;
alter table orders        enable row level security;
alter table order_items   enable row level security;
alter table bookings      enable row level security;
alter table audit_logs    enable row level security;
alter table stripe_events enable row level security;  -- no policies: service role only

create policy profile_read   on profiles for select using (id = (select auth.uid()));
create policy profile_update on profiles for update using (id = (select auth.uid())) with check (id = (select auth.uid()));

create policy org_read   on organizations for select using (not is_archived or is_org_role(id, 'owner'));
create policy org_update on organizations for update using (is_org_role(id, 'owner')) with check (is_org_role(id, 'owner'));

create policy member_read   on org_members for select using (user_id = (select auth.uid()) or is_org_role(org_id, 'owner', 'admin'));
create policy member_insert on org_members for insert with check (is_org_role(org_id, 'owner'));
create policy member_update on org_members for update using (is_org_role(org_id, 'owner')) with check (is_org_role(org_id, 'owner'));
create policy member_delete on org_members for delete using (is_org_role(org_id, 'owner'));

create policy sub_read on subscriptions for select using (is_org_role(org_id, 'owner', 'admin', 'staff'));  -- writes: none

create policy product_read   on products for select using ((is_active and not is_archived) or is_org_role(org_id, 'owner', 'admin', 'staff'));
create policy product_insert on products for insert with check (is_org_role(org_id, 'owner', 'admin'));
create policy product_update on products for update using (is_org_role(org_id, 'owner', 'admin')) with check (is_org_role(org_id, 'owner', 'admin'));

create policy resource_read   on resources for select using ((is_active and not is_archived) or is_org_role(org_id, 'owner', 'admin', 'staff'));
create policy resource_insert on resources for insert with check (is_org_role(org_id, 'owner', 'admin'));
create policy resource_update on resources for update using (is_org_role(org_id, 'owner', 'admin')) with check (is_org_role(org_id, 'owner', 'admin'));

create policy order_read   on orders for select using (user_id = (select auth.uid()) or is_org_role(org_id, 'owner', 'admin'));
create policy order_update on orders for update using (is_org_role(org_id, 'owner', 'admin')) with check (is_org_role(org_id, 'owner', 'admin'));
create policy item_read    on order_items for select using (exists (select 1 from orders o where o.id = order_items.order_id));

create policy booking_read   on bookings for select using (user_id = (select auth.uid()) or is_org_role(org_id, 'owner', 'admin'));
create policy booking_update on bookings for update using (is_org_role(org_id, 'owner', 'admin')) with check (is_org_role(org_id, 'owner', 'admin'));

create policy audit_read on audit_logs for select using (is_org_role(org_id, 'owner', 'admin'));

-- No DELETE policy exists on orders, bookings, products or resources: records are archived, never removed.

-- ───────────── privileges: start from nothing, grant only what the app needs ─────────────
revoke all on all tables in schema public from anon, authenticated;
grant select on organizations, products, resources to anon, authenticated;
grant select on profiles, org_members, subscriptions, orders, order_items, bookings, audit_logs,
                order_fulfillment, assigned_bookings, team to authenticated;
grant insert on products, resources to authenticated;
grant insert, delete, update (role) on org_members to authenticated;
grant update (full_name) on profiles to authenticated;
grant update (name, is_archived) on organizations to authenticated;
grant update (name, description, amount_cents, stock_count, is_active, is_archived) on products to authenticated;
grant update (name, description, amount_cents, slot_minutes, is_active, is_archived) on resources to authenticated;
grant update (status) on orders to authenticated;
grant update (status, assigned_to) on bookings to authenticated;
revoke update, delete, truncate on audit_logs from public, anon, authenticated, service_role;

revoke execute on function create_organization, check_and_reserve_inventory, book_slot, revenue_summary, cancel_pending_order
  from public, anon;
grant execute on function create_organization, check_and_reserve_inventory, book_slot, revenue_summary to authenticated;
grant execute on function cancel_pending_order to service_role;
revoke execute on function taken_slots from public;
grant execute on function taken_slots to anon, authenticated;
