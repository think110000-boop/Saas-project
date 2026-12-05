-- Member side of slotwise: onboarding profile, resume storage, saved profiles, messages, session requests.
-- Directory profiles are static demo data in the app, so profile_id is validated by pattern, not by a foreign key.
create type persona as enum ('doctor', 'consultant', 'fitness_coach', 'other_coach');

create table member_profiles (
  user_id uuid primary key references auth.users on delete cascade,
  persona persona,
  full_name text check (char_length(full_name) between 2 and 80),
  work_start time,
  work_end time,
  work_tz text check (char_length(work_tz) <= 64),
  resume_path text,
  resume_name text check (char_length(resume_name) <= 120),
  onboarded_at timestamptz,
  created_at timestamptz not null default now(),
  check ((work_start is null) = (work_end is null)),
  check (resume_path is null or resume_path = user_id::text || '/resume')  -- one fixed object per user
);

create table saved_profiles (
  user_id uuid not null references auth.users on delete cascade,
  profile_id text not null check (profile_id ~ '^(doc|fit|coa|con)-[1-7]$'),
  created_at timestamptz not null default now(),
  primary key (user_id, profile_id)
);

create table profile_messages (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users on delete cascade,
  profile_id text not null check (profile_id ~ '^(doc|fit|coa|con)-[1-7]$'),
  body text not null check (char_length(body) between 1 and 2000),
  created_at timestamptz not null default now()
);
create index on profile_messages (user_id, created_at desc);

create table schedule_requests (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users on delete cascade,
  profile_id text not null check (profile_id ~ '^(doc|fit|coa|con)-[1-7]$'),
  starts_at timestamptz not null,  -- UTC
  note text check (char_length(note) <= 500),
  status text not null default 'requested' check (status in ('requested', 'canceled')),
  created_at timestamptz not null default now(),
  unique (user_id, profile_id, starts_at)
);
create index on schedule_requests (user_id, starts_at);

create table mimi_usage (  -- one row per assistant call; used for rate limiting
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users on delete cascade,
  created_at timestamptz not null default now()
);
create index on mimi_usage (user_id, created_at desc);

-- ───────────── abuse limits and input rules ─────────────
create function limit_messages() returns trigger language plpgsql security definer set search_path = public as $$
begin
  if (select count(*) from profile_messages where user_id = new.user_id and created_at > now() - interval '1 hour') >= 20 then
    raise exception 'RATE_LIMIT: too many messages, try again in a while';
  end if;
  return new;
end $$;
create trigger messages_limit before insert on profile_messages for each row execute function limit_messages();

create function check_schedule() returns trigger language plpgsql security definer set search_path = public as $$
begin
  if new.starts_at <= now() or new.starts_at > now() + interval '1 year' then
    raise exception 'INVALID: pick a time within the next year';
  end if;
  if (select count(*) from schedule_requests where user_id = new.user_id and status = 'requested' and starts_at > now()) >= 20 then
    raise exception 'RATE_LIMIT: you have too many open session requests';
  end if;
  return new;
end $$;
create trigger schedule_check before insert on schedule_requests for each row execute function check_schedule();

-- ───────────── row level security: everything is private to its owner ─────────────
alter table member_profiles   enable row level security;
alter table saved_profiles    enable row level security;
alter table profile_messages  enable row level security;
alter table schedule_requests enable row level security;
alter table mimi_usage        enable row level security;

create policy me_read   on member_profiles for select using (user_id = (select auth.uid()));
create policy me_insert on member_profiles for insert with check (user_id = (select auth.uid()));
create policy me_update on member_profiles for update using (user_id = (select auth.uid())) with check (user_id = (select auth.uid()));

create policy saved_read   on saved_profiles for select using (user_id = (select auth.uid()));
create policy saved_insert on saved_profiles for insert with check (user_id = (select auth.uid()));
create policy saved_delete on saved_profiles for delete using (user_id = (select auth.uid()));

create policy msg_read   on profile_messages for select using (user_id = (select auth.uid()));
create policy msg_insert on profile_messages for insert with check (user_id = (select auth.uid()));

create policy sched_read   on schedule_requests for select using (user_id = (select auth.uid()));
create policy sched_insert on schedule_requests for insert with check (user_id = (select auth.uid()));
create policy sched_update on schedule_requests for update using (user_id = (select auth.uid())) with check (user_id = (select auth.uid()));

create policy usage_read   on mimi_usage for select using (user_id = (select auth.uid()));
create policy usage_insert on mimi_usage for insert with check (user_id = (select auth.uid()));

revoke all on member_profiles, saved_profiles, profile_messages, schedule_requests, mimi_usage from anon, authenticated;
grant select, insert on member_profiles to authenticated;
grant update (user_id, persona, full_name, work_start, work_end, work_tz, resume_path, resume_name, onboarded_at) on member_profiles to authenticated;
grant select, insert, delete on saved_profiles to authenticated;
grant select, insert on profile_messages to authenticated;   -- messages are never edited or deleted by the client
grant select, insert on schedule_requests to authenticated;
grant update (status) on schedule_requests to authenticated; -- cancel only
grant select, insert on mimi_usage to authenticated;
revoke usage, select on sequence mimi_usage_id_seq from anon;
grant usage on sequence mimi_usage_id_seq to authenticated;

-- ───────────── private resume bucket: 5 MB, documents only, one folder per user ─────────────
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('resumes', 'resumes', false, 5242880, array[
  'application/pdf', 'application/msword',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document'])
on conflict (id) do nothing;

create policy resume_read   on storage.objects for select to authenticated
  using (bucket_id = 'resumes' and (storage.foldername(name))[1] = (select auth.uid())::text);
create policy resume_insert on storage.objects for insert to authenticated
  with check (bucket_id = 'resumes' and (storage.foldername(name))[1] = (select auth.uid())::text);
create policy resume_update on storage.objects for update to authenticated
  using (bucket_id = 'resumes' and (storage.foldername(name))[1] = (select auth.uid())::text)
  with check (bucket_id = 'resumes' and (storage.foldername(name))[1] = (select auth.uid())::text);
create policy resume_delete on storage.objects for delete to authenticated
  using (bucket_id = 'resumes' and (storage.foldername(name))[1] = (select auth.uid())::text);

-- PostgREST upserts (INSERT .. ON CONFLICT DO UPDATE) need UPDATE on every payload column. Keys stay immutable:
-- RLS WITH CHECK pins user_id to the caller and the guard_member trigger rejects org_id/user_id changes.
grant update (org_id, user_id) on org_members to authenticated;
