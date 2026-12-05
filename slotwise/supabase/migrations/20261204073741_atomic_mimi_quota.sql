create or replace function consume_mimi_quota()
returns text
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
begin
  if uid is null then
    raise exception 'AUTH_REQUIRED';
  end if;

  perform pg_advisory_xact_lock(4815162342);

  if (select count(*) from mimi_usage where created_at > now() - interval '1 minute') >= 4 then
    return 'global_limit';
  end if;

  perform pg_advisory_xact_lock(hashtextextended(uid::text, 4815162342));

  if (select count(*) from mimi_usage
      where user_id = uid and created_at > now() - interval '1 hour') >= 20 then
    return 'user_limit';
  end if;

  insert into mimi_usage(user_id) values (uid);
  return 'allowed';
end;
$$;

revoke all on function consume_mimi_quota() from public, anon;
grant execute on function consume_mimi_quota() to authenticated;
revoke insert on mimi_usage from anon, authenticated;
revoke usage, select on sequence mimi_usage_id_seq from anon, authenticated;