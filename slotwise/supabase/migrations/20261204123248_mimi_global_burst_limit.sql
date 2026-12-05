create or replace function public.consume_mimi_quota()
returns text
language plpgsql
security definer
set search_path = public
as $$
declare uid uuid := auth.uid();
begin
  if uid is null then raise exception 'AUTH_REQUIRED'; end if;

  -- A modest shared burst ceiling prevents provider-cost spikes without
  -- blocking normal portfolio testing after only a handful of messages.
  perform pg_advisory_xact_lock(4815162342);
  if (select count(*) from public.mimi_usage
      where created_at > now() - interval '1 minute') >= 30 then
    return 'global_limit';
  end if;

  perform pg_advisory_xact_lock(hashtextextended(uid::text, 4815162342));
  if (select count(*) from public.mimi_usage
      where user_id = uid and created_at > now() - interval '1 hour') >= 15 then
    return 'user_hour_limit';
  end if;
  if (select count(*) from public.mimi_usage
      where user_id = uid and created_at > now() - interval '1 day') >= 40 then
    return 'user_daily_limit';
  end if;

  insert into public.mimi_usage(user_id) values (uid);
  return 'allowed';
end;
$$;

revoke all on function public.consume_mimi_quota() from public, anon;
grant execute on function public.consume_mimi_quota() to authenticated;