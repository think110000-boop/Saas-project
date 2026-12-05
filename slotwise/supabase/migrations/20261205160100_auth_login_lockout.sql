-- Atomic per-identity login throttling. Failed credentials and concurrent in-flight
-- attempts are tracked separately so provider outages never count as password failures.
create table if not exists public.auth_login_attempts (
  email_hash text primary key check (email_hash ~ '^[0-9a-f]{64}$'),
  failed_count integer not null default 0 check (failed_count between 0 and 3),
  in_flight_count integer not null default 0 check (in_flight_count between 0 and 3),
  window_started_at timestamptz not null default now(),
  locked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.auth_login_attempts enable row level security;
revoke all on public.auth_login_attempts from public, anon, authenticated;
grant all on public.auth_login_attempts to service_role;

create or replace function public.auth_login_reserve(p_email_hash text)
returns table(locked boolean, retry_after_seconds integer, attempts integer)
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
declare
  v_row public.auth_login_attempts%rowtype;
  v_now timestamptz := now();
begin
  if p_email_hash is null or p_email_hash !~ '^[0-9a-f]{64}$' then
    return query select true, 900, 3;
    return;
  end if;

  perform pg_advisory_xact_lock(hashtextextended(p_email_hash, 0));
  select * into v_row from public.auth_login_attempts where email_hash = p_email_hash for update;

  if not found then
    insert into public.auth_login_attempts(email_hash, failed_count, in_flight_count, window_started_at, updated_at)
    values (p_email_hash, 0, 1, v_now, v_now)
    returning * into v_row;
    return query select false, 0, 1;
    return;
  end if;

  if v_row.locked_until is not null and v_row.locked_until > v_now then
    return query select true, greatest(1, ceil(extract(epoch from (v_row.locked_until - v_now)))::integer),
      v_row.failed_count + v_row.in_flight_count;
    return;
  end if;

  if v_row.window_started_at <= v_now - interval '15 minutes' then
    update public.auth_login_attempts
      set failed_count = 0, in_flight_count = 0, window_started_at = v_now,
          locked_until = null, updated_at = v_now
      where email_hash = p_email_hash
      returning * into v_row;
  end if;

  if v_row.failed_count >= 3 then
    update public.auth_login_attempts
      set locked_until = v_now + interval '15 minutes', updated_at = v_now
      where email_hash = p_email_hash
      returning * into v_row;
    return query select true, 900, v_row.failed_count;
    return;
  end if;

  if v_row.failed_count + v_row.in_flight_count >= 3 then
    return query select true, 15, v_row.failed_count + v_row.in_flight_count;
    return;
  end if;

  update public.auth_login_attempts
    set in_flight_count = in_flight_count + 1, updated_at = v_now
    where email_hash = p_email_hash
    returning * into v_row;

  return query select false, 0, v_row.failed_count + v_row.in_flight_count;
end;
$$;

create or replace function public.auth_login_failure(p_email_hash text)
returns void
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
declare
  v_failed integer;
begin
  if p_email_hash is null or p_email_hash !~ '^[0-9a-f]{64}$' then
    return;
  end if;
  perform pg_advisory_xact_lock(hashtextextended(p_email_hash, 0));
  update public.auth_login_attempts
    set in_flight_count = greatest(0, in_flight_count - 1),
        failed_count = least(3, failed_count + 1),
        updated_at = now()
    where email_hash = p_email_hash
    returning failed_count into v_failed;
  if v_failed >= 3 then
    update public.auth_login_attempts
      set locked_until = now() + interval '15 minutes', updated_at = now()
      where email_hash = p_email_hash;
  end if;
end;
$$;

create or replace function public.auth_login_release(p_email_hash text)
returns void
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
begin
  if p_email_hash is null or p_email_hash !~ '^[0-9a-f]{64}$' then
    return;
  end if;
  perform pg_advisory_xact_lock(hashtextextended(p_email_hash, 0));
  update public.auth_login_attempts
    set in_flight_count = greatest(0, in_flight_count - 1), updated_at = now()
    where email_hash = p_email_hash
      and (locked_until is null or locked_until <= now());
end;
$$;

create or replace function public.auth_login_clear(p_email_hash text)
returns void
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
begin
  if p_email_hash is not null and p_email_hash ~ '^[0-9a-f]{64}$' then
    perform pg_advisory_xact_lock(hashtextextended(p_email_hash, 0));
    delete from public.auth_login_attempts where email_hash = p_email_hash;
  end if;
end;
$$;

revoke all on function public.auth_login_reserve(text) from public, anon, authenticated;
revoke all on function public.auth_login_failure(text) from public, anon, authenticated;
revoke all on function public.auth_login_release(text) from public, anon, authenticated;
revoke all on function public.auth_login_clear(text) from public, anon, authenticated;
grant execute on function public.auth_login_reserve(text) to service_role;
grant execute on function public.auth_login_failure(text) to service_role;
grant execute on function public.auth_login_release(text) to service_role;
grant execute on function public.auth_login_clear(text) to service_role;
