-- ImmoAI: invite-only cloud pilot. Apply in a dedicated Supabase project.
-- No service secrets or user credentials belong in this repository.
begin;
create schema if not exists immoai_private;
revoke all on schema immoai_private from public, anon, authenticated;
grant usage on schema immoai_private to authenticated, service_role;
create table if not exists immoai_private.members (
  user_id uuid primary key references auth.users(id) on delete cascade,
  added_at timestamptz not null default now()
);
alter table immoai_private.members enable row level security;
revoke all on immoai_private.members from public, anon, authenticated;
create or replace function immoai_private.pilot_allowed()
returns boolean language sql stable security definer set search_path = ''
as $$ select auth.uid() is not null and exists (
  select 1 from immoai_private.members m where m.user_id = auth.uid()
) $$;
revoke all on function immoai_private.pilot_allowed() from public, anon;
grant execute on function immoai_private.pilot_allowed() to authenticated;

create table if not exists public.immoai_workspaces (
  user_id uuid primary key references auth.users(id) on delete cascade,
  payload jsonb not null,
  revision integer not null check (revision > 0),
  updated_at timestamptz not null default now(),
  constraint immoai_payload_limit check (octet_length(payload::text) <= 500000),
  constraint immoai_payload_shape check (coalesce(
    jsonb_typeof(payload) = 'object'
    and payload->>'version' = '1'
    and jsonb_typeof(payload->'leads') = 'array'
    and jsonb_typeof(payload->'homes') = 'array'
    and jsonb_typeof(payload->'visits') = 'array'
    and jsonb_typeof(payload->'threshold') = 'number', false))
);
alter table public.immoai_workspaces enable row level security;
revoke all on public.immoai_workspaces from public, anon, authenticated;
grant select, delete on public.immoai_workspaces to authenticated;
drop policy if exists immoai_read_own on public.immoai_workspaces;
create policy immoai_read_own on public.immoai_workspaces
for select to authenticated using (
  user_id = (select auth.uid()) and (select immoai_private.pilot_allowed())
);
drop policy if exists immoai_delete_own on public.immoai_workspaces;
create policy immoai_delete_own on public.immoai_workspaces
for delete to authenticated using (
  user_id = (select auth.uid()) and (select immoai_private.pilot_allowed())
);

-- Optimistic concurrency: don't silently overwrite a newer copy.
-- Privileged function deliberately derives the owner from the verified JWT,
-- never from a caller-supplied user id. Direct writes are revoked above.
create or replace function immoai_private.save_workspace(p_payload jsonb, p_expected_revision integer)
returns integer language plpgsql security definer set search_path = ''
as $$
declare uid uuid := auth.uid(); next_revision integer;
begin
  if uid is null or not immoai_private.pilot_allowed() then
    raise exception 'Pilot access required' using errcode = '42501';
  end if;
  if p_expected_revision is null or p_expected_revision < 0 or p_expected_revision >= 2147483647 then
    raise exception 'Invalid revision' using errcode = '22023';
  end if;
  if p_payload is null or pg_catalog.jsonb_typeof(p_payload) is distinct from 'object'
     or pg_catalog.octet_length(p_payload::text) > 500000
     or p_payload->>'version' is distinct from '1' then
    raise exception 'Invalid workfile' using errcode = '22023';
  end if;
  if pg_catalog.jsonb_typeof(p_payload->'leads') is distinct from 'array'
     or pg_catalog.jsonb_typeof(p_payload->'homes') is distinct from 'array'
     or pg_catalog.jsonb_typeof(p_payload->'visits') is distinct from 'array'
     or pg_catalog.jsonb_typeof(p_payload->'threshold') is distinct from 'number' then
    raise exception 'Invalid workfile fields' using errcode = '22023';
  end if;
  if pg_catalog.jsonb_array_length(p_payload->'leads') > 1000
     or pg_catalog.jsonb_array_length(p_payload->'homes') > 1000
     or pg_catalog.jsonb_array_length(p_payload->'visits') > 1000 then
    raise exception 'Workfile limit exceeded' using errcode = '22023';
  end if;
  if p_expected_revision = 0 then
    insert into public.immoai_workspaces(user_id,payload,revision)
      values(uid,p_payload,1) on conflict(user_id) do nothing returning revision into next_revision;
  else
    update public.immoai_workspaces set payload=p_payload,
      revision=revision+1, updated_at=pg_catalog.now()
      where user_id=uid and revision=p_expected_revision returning revision into next_revision;
  end if;
  if next_revision is null then
    raise exception 'Workspace changed; load the latest version' using errcode = '40001';
  end if;
  return next_revision;
end $$;
revoke all on function immoai_private.save_workspace(jsonb,integer) from public, anon;
grant execute on function immoai_private.save_workspace(jsonb,integer) to authenticated;

-- Optional AI usage: reserve quota before contacting the external provider.
-- Both per-user and global limits; failed provider calls still consume a slot.
create table if not exists immoai_private.ai_usage (
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users(id) on delete cascade,
  called_at timestamptz not null default now()
);
create index if not exists immoai_ai_user_date on immoai_private.ai_usage(user_id,called_at);
create index if not exists immoai_ai_date on immoai_private.ai_usage(called_at);
alter table immoai_private.ai_usage enable row level security;
revoke all on immoai_private.ai_usage from public, anon, authenticated;
create or replace function immoai_private.reserve_ai(p_user uuid)
returns boolean language plpgsql security definer set search_path = ''
as $$
begin
  if p_user is null or not exists(select 1 from immoai_private.members where user_id=p_user) then return false; end if;
  perform pg_catalog.pg_advisory_xact_lock(617294105);
  if (select count(*) from immoai_private.ai_usage where user_id=p_user and called_at>=pg_catalog.now()-interval '24 hours') >= 5
    or (select count(*) from immoai_private.ai_usage where called_at>=pg_catalog.now()-interval '30 days') >= 50
    then return false;
  end if;
  insert into immoai_private.ai_usage(user_id) values(p_user);
  return true;
end $$;
revoke all on function immoai_private.reserve_ai(uuid) from public, anon, authenticated;
grant execute on function immoai_private.reserve_ai(uuid) to service_role;
create or replace function public.immoai_pilot_allowed() returns boolean language sql stable security invoker set search_path = '' as $$ select immoai_private.pilot_allowed() $$;
revoke all on function public.immoai_pilot_allowed() from public, anon;
grant execute on function public.immoai_pilot_allowed() to authenticated;
create or replace function public.immoai_save_workspace(p_payload jsonb,p_expected_revision integer) returns integer language sql security invoker set search_path = '' as $$ select immoai_private.save_workspace(p_payload,p_expected_revision) $$;
revoke all on function public.immoai_save_workspace(jsonb,integer) from public, anon;
grant execute on function public.immoai_save_workspace(jsonb,integer) to authenticated;
create or replace function public.immoai_reserve_ai(p_user uuid) returns boolean language sql security invoker set search_path = '' as $$ select immoai_private.reserve_ai(p_user) $$;
revoke all on function public.immoai_reserve_ai(uuid) from public, anon, authenticated;
grant execute on function public.immoai_reserve_ai(uuid) to service_role;
commit;
-- Create a test Auth user in the dashboard, with their consent, then allow its UUID:
-- insert into immoai_private.members(user_id) values ('<AUTH_USER_UUID>');
-- Before any customer data: configure secure invitations, recovery, backups, retention,
-- production privacy terms and independently verify row isolation and access controls.
