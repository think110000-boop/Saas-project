-- Final, server-only CAPTCHA and provider quota state.
-- This migration is intentionally ordered after 0006_security_hardening.sql,
-- 0007_auth_login_lockout.sql and 0008_demo_no_admin.sql.

-- A user must never be able to assert their own CAPTCHA verification timestamp.
alter table public.member_profiles
  add column if not exists captcha_verified_at timestamptz;

revoke insert on public.member_profiles from public, anon, authenticated;
grant insert (
  user_id, persona, full_name, work_start, work_end, work_tz,
  resume_path, resume_name, onboarded_at
) on public.member_profiles to authenticated;
grant all on public.member_profiles to service_role;

-- Usage rows are internal accounting, not client data. Prevent forged rows from
-- exhausting global or per-IP quotas, and prevent users from reading other counters.
alter table public.mimi_usage add column if not exists ip_hash text;
alter table public.mimi_usage enable row level security;
revoke all on public.mimi_usage from public, anon, authenticated;
grant all on public.mimi_usage to service_role;
drop policy if exists usage_insert on public.mimi_usage;
drop policy if exists usage_read on public.mimi_usage;
revoke usage, select on sequence public.mimi_usage_id_seq from public, anon, authenticated;
grant usage, select on sequence public.mimi_usage_id_seq to service_role;
create index if not exists mimi_usage_ip_hash_created_idx
  on public.mimi_usage (ip_hash, created_at desc);

drop function if exists public.consume_mimi_quota();
drop function if exists public.consume_mimi_quota(uuid);
drop function if exists public.consume_mimi_quota(uuid, text);

create or replace function public.consume_mimi_quota(p_user uuid, p_ip_hash text)
returns text
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
declare
  uid uuid := p_user;
begin
  if auth.role() is distinct from 'service_role' then raise exception 'FORBIDDEN'; end if;
  if uid is null then raise exception 'AUTH_REQUIRED'; end if;
  if p_ip_hash is null or p_ip_hash !~ '^[0-9a-f]{64}$' then raise exception 'INVALID_IP_HASH'; end if;

  perform pg_advisory_xact_lock(4815162342);
  delete from public.mimi_usage where created_at < now() - interval '2 days';

  if (select count(*) from public.mimi_usage where created_at > now() - interval '1 minute') >= 10 then
    return 'global_limit';
  end if;
  if (select count(*) from public.mimi_usage where created_at > now() - interval '1 day') >= 150 then
    return 'global_daily_limit';
  end if;

  perform pg_advisory_xact_lock(hashtextextended(uid::text, 4815162342));
  if (select count(*) from public.mimi_usage
      where user_id = uid and created_at > now() - interval '1 hour') >= 5 then
    return 'user_hour_limit';
  end if;
  if (select count(*) from public.mimi_usage
      where user_id = uid and created_at > now() - interval '1 day') >= 10 then
    return 'user_daily_limit';
  end if;

  perform pg_advisory_xact_lock(hashtextextended(p_ip_hash, 4815162344));
  if (select count(*) from public.mimi_usage
      where ip_hash = p_ip_hash and created_at > now() - interval '1 day') >= 15 then
    return 'ip_daily_limit';
  end if;

  insert into public.mimi_usage(user_id, ip_hash) values (uid, p_ip_hash);
  return 'allowed';
end;
$$;
revoke all on function public.consume_mimi_quota(uuid, text) from public, anon, authenticated;
grant execute on function public.consume_mimi_quota(uuid, text) to service_role;

create table if not exists public.stripe_api_usage (
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users on delete cascade,
  action text not null check (action in ('checkout', 'refund')),
  created_at timestamptz not null default now()
);
create index if not exists stripe_api_usage_user_action_created_idx
  on public.stripe_api_usage (user_id, action, created_at desc);
alter table public.stripe_api_usage enable row level security;
revoke all on public.stripe_api_usage from public, anon, authenticated;
grant all on public.stripe_api_usage to service_role;
grant usage, select on sequence public.stripe_api_usage_id_seq to service_role;

create or replace function public.consume_stripe_quota(p_user_id uuid, p_action text)
returns text
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
declare
  uid uuid := p_user_id;
begin
  if auth.role() is distinct from 'service_role' then raise exception 'FORBIDDEN'; end if;
  if uid is null then raise exception 'AUTH_REQUIRED'; end if;
  if p_action is null or p_action not in ('checkout', 'refund') then raise exception 'INVALID_ACTION'; end if;

  perform pg_advisory_xact_lock(4815162343);
  delete from public.stripe_api_usage where created_at < now() - interval '2 days';
  if (select count(*) from public.stripe_api_usage where created_at > now() - interval '1 minute') >= 60 then
    return 'global_limit';
  end if;

  perform pg_advisory_xact_lock(hashtextextended(uid::text || ':' || p_action, 4815162343));
  if p_action = 'checkout' then
    if (select count(*) from public.stripe_api_usage
        where user_id = uid and action = p_action and created_at > now() - interval '10 minutes') >= 5 then
      return 'user_checkout_limit';
    end if;
    if (select count(*) from public.stripe_api_usage
        where user_id = uid and action = p_action and created_at > now() - interval '1 day') >= 20 then
      return 'user_checkout_daily_limit';
    end if;
  else
    if (select count(*) from public.stripe_api_usage
        where user_id = uid and action = p_action and created_at > now() - interval '1 hour') >= 5 then
      return 'user_refund_limit';
    end if;
  end if;

  insert into public.stripe_api_usage(user_id, action) values (uid, p_action);
  return 'allowed';
end;
$$;
revoke all on function public.consume_stripe_quota(uuid, text) from public, anon, authenticated;
grant execute on function public.consume_stripe_quota(uuid, text) to service_role;

-- Limit profile-message inserts atomically per account and retain only the newest 20.
create or replace function public.limit_messages()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
begin
  if new.user_id is distinct from auth.uid() then
    raise exception 'FORBIDDEN';
  end if;
  perform pg_advisory_xact_lock(hashtextextended(new.user_id::text, 20261204));
  if (select count(*) from public.profile_messages
      where user_id = new.user_id and created_at > now() - interval '1 hour') >= 20 then
    raise exception 'RATE_LIMIT: too many messages, try again in a while';
  end if;
  return new;
end;
$$;
revoke all on function public.limit_messages() from public, anon, authenticated;

create or replace function public.prune_profile_message_history()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
begin
  delete from public.profile_messages
  where id in (
    select id
    from public.profile_messages
    where user_id = new.user_id
    order by created_at desc, id desc
    offset 20
  );
  return null;
end;
$$;
revoke all on function public.prune_profile_message_history() from public, anon, authenticated;
drop trigger if exists messages_prune_history on public.profile_messages;
create trigger messages_prune_history
after insert on public.profile_messages
for each row execute function public.prune_profile_message_history();

-- One-time Shopify OAuth state and webhook replay protection. All records are
-- service-role-only; browser sessions never receive Shopify tokens or replay rows.
create table if not exists public.shopify_oauth_states (
  nonce_hash text primary key check (nonce_hash ~ '^[0-9a-f]{64}$'),
  org_id uuid not null references public.organizations(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  shop_domain text not null check (shop_domain ~ '^[a-z0-9][a-z0-9-]*\.myshopify\.com$'),
  expires_at timestamptz not null,
  consumed_at timestamptz,
  created_at timestamptz not null default now()
);
alter table public.shopify_oauth_states enable row level security;
revoke all on public.shopify_oauth_states from public, anon, authenticated;
grant all on public.shopify_oauth_states to service_role;
create index if not exists shopify_oauth_states_expiry_idx
  on public.shopify_oauth_states (expires_at);

create table if not exists public.shopify_webhook_events (
  id text primary key check (length(id) between 1 and 200),
  shop_domain text not null check (shop_domain ~ '^[a-z0-9][a-z0-9-]*\.myshopify\.com$'),
  topic text not null,
  received_at timestamptz not null default now()
);
alter table public.shopify_webhook_events enable row level security;
revoke all on public.shopify_webhook_events from public, anon, authenticated;
grant all on public.shopify_webhook_events to service_role;
create index if not exists shopify_webhook_events_received_idx
  on public.shopify_webhook_events (received_at);

create or replace function public.process_shopify_webhook(
  p_webhook_id text,
  p_shop_domain text,
  p_topic text
)
returns text
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
begin
  if auth.role() is distinct from 'service_role' then raise exception 'FORBIDDEN'; end if;
  if p_webhook_id is null or length(p_webhook_id) < 1 or length(p_webhook_id) > 200 then
    raise exception 'INVALID_WEBHOOK_ID';
  end if;
  if p_shop_domain is null or p_shop_domain !~ '^[a-z0-9][a-z0-9-]*\.myshopify\.com$' then
    raise exception 'INVALID_SHOP_DOMAIN';
  end if;
  if p_topic is null or p_topic not in (
    'app/uninstalled', 'shop/redact', 'customers/data_request', 'customers/redact'
  ) then
    raise exception 'INVALID_WEBHOOK_TOPIC';
  end if;

  delete from public.shopify_webhook_events
  where received_at < now() - interval '90 days';

  insert into public.shopify_webhook_events(id, shop_domain, topic)
  values (p_webhook_id, p_shop_domain, p_topic)
  on conflict (id) do nothing;

  if not found then return 'duplicate'; end if;

  if p_topic in ('app/uninstalled', 'shop/redact') then
    delete from public.shopify_connections where shop_domain = p_shop_domain;
    delete from public.shopify_oauth_states where shop_domain = p_shop_domain;
  end if;

  if p_topic = 'shop/redact' then
    -- Shopify requests removal of shop data. The ledger contains only store metadata.
    delete from public.shopify_webhook_events where shop_domain = p_shop_domain;
  end if;

  -- The demo does not persist customer records; data-request/redact events therefore
  -- have no customer payload to export or erase. The receipt proves the event was handled.
  return 'processed';
end;
$$;
revoke all on function public.process_shopify_webhook(text, text, text) from public, anon, authenticated;
grant execute on function public.process_shopify_webhook(text, text, text) to service_role;
