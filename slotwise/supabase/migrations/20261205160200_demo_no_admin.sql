-- Slotwise demo has no platform administrators, store admins, or staff accounts.
-- Store creators retain tenant-scoped ownership only for their own products, orders and billing.
begin;

-- Existing elevated/team memberships are demoted to ordinary customers before enforcing the invariant.
update public.org_members
   set role = 'customer'
 where role <> 'owner';

-- This constraint is enforced by PostgreSQL for every role, including service_role.
-- No API caller, server action, webhook, or service credential can create an admin/staff membership.
alter table public.org_members
  drop constraint if exists org_members_demo_roles_only;
alter table public.org_members
  add constraint org_members_demo_roles_only
  check (role in ('owner', 'customer'));

-- Remove any stale staff assignments; the demo has no staff/team feature.
update public.bookings set assigned_to = null where assigned_to is not null;

-- Remove legacy team/staff projections and their helper routines from the demo API.
drop view if exists public.team;
drop view if exists public.assigned_bookings;
drop view if exists public.order_fulfillment;
drop function if exists public.order_item_count(uuid);
drop function if exists public.validate_booking_assignment() cascade;

-- Remove the legacy cross-tenant profile reader; no team directory is part of this demo.
drop policy if exists profile_read_org_admin on public.profiles;

-- No team, admin, or staff management exists in this demo. Memberships are
-- created only by the SECURITY DEFINER create_organization() routine; browser
-- sessions can read their own membership but cannot create, promote, or delete one.
revoke insert, update, delete on public.org_members from public, anon, authenticated;
grant select on public.org_members to authenticated;

-- Remove obsolete elevated-role predicates from every live RLS policy. The role
-- CHECK constraint below is the database invariant; these policies independently
-- express the same least-privilege rule rather than relying on that invariant alone.
drop policy if exists booking_read on public.bookings;
create policy booking_read on public.bookings for select
using (user_id = (select auth.uid()) or public.is_org_role(org_id, 'owner'));

drop policy if exists booking_update on public.bookings;
create policy booking_update on public.bookings for update
using (public.is_org_role(org_id, 'owner'))
with check (public.is_org_role(org_id, 'owner'));

drop policy if exists order_read on public.orders;
create policy order_read on public.orders for select
using (user_id = (select auth.uid()) or public.is_org_role(org_id, 'owner'));

drop policy if exists order_update on public.orders;
create policy order_update on public.orders for update
using (public.is_org_role(org_id, 'owner'))
with check (public.is_org_role(org_id, 'owner'));

drop policy if exists member_read on public.org_members;
create policy member_read on public.org_members for select
using (user_id = (select auth.uid()) or public.is_org_role(org_id, 'owner'));

drop policy if exists member_insert on public.org_members;
drop policy if exists member_update on public.org_members;
drop policy if exists member_delete on public.org_members;

drop policy if exists product_read on public.products;
create policy product_read on public.products for select
using ((is_active and not is_archived) or public.is_org_role(org_id, 'owner'));

drop policy if exists product_insert on public.products;
create policy product_insert on public.products for insert
with check (public.is_org_role(org_id, 'owner'));

drop policy if exists product_update on public.products;
create policy product_update on public.products for update
using (public.is_org_role(org_id, 'owner'))
with check (public.is_org_role(org_id, 'owner'));

drop policy if exists sub_read on public.subscriptions;
create policy sub_read on public.subscriptions for select
using (public.is_org_role(org_id, 'owner'));

drop policy if exists resource_read on public.resources;
create policy resource_read on public.resources for select
using ((is_active and not is_archived) or public.is_org_role(org_id, 'owner'));

drop policy if exists resource_insert on public.resources;
create policy resource_insert on public.resources for insert
with check (public.is_org_role(org_id, 'owner'));

drop policy if exists resource_update on public.resources;
create policy resource_update on public.resources for update
using (public.is_org_role(org_id, 'owner'))
with check (public.is_org_role(org_id, 'owner'));

drop policy if exists audit_read on public.audit_logs;
create policy audit_read on public.audit_logs for select
using (public.is_org_role(org_id, 'owner'));

-- The old admin_orders RPC is replaced with an explicitly tenant-owner-scoped projection.
drop function if exists public.admin_orders(uuid);
create or replace function public.store_orders(p_org uuid)
returns table (
  id uuid,
  status public.order_status,
  total_cents integer,
  currency character(3),
  created_at timestamptz
)
language sql
stable
security definer
set search_path = pg_catalog, public
as $$
  select o.id, o.status, o.total_cents, o.currency, o.created_at
    from public.orders o
   where o.org_id = p_org
     and not o.is_archived
     and public.is_org_role(p_org, 'owner')
   order by o.created_at desc
   limit 50
$$;

revoke all on function public.store_orders(uuid) from public, anon;
revoke execute on function public.store_orders(uuid) from anon;
grant execute on function public.store_orders(uuid) to authenticated;

-- Revenue and store-level management remain scoped to the signed-in owner of this exact tenant.
create or replace function public.revenue_summary(p_org uuid)
returns table (revenue_cents bigint, orders_paid bigint, bookings_active bigint)
language sql
stable
security definer
set search_path = pg_catalog, public
as $$
  select coalesce(sum(total_cents) filter (where status in ('paid', 'fulfilled')), 0),
         count(*) filter (where status in ('paid', 'fulfilled')),
         (select count(*) from public.bookings b where b.org_id = p_org and b.status <> 'canceled')
    from public.orders
   where org_id = p_org
     and public.is_org_role(p_org, 'owner')
$$;

commit;
