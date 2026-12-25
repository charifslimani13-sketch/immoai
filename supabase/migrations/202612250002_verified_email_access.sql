create table if not exists immoai_private.approved_emails(email text primary key check (email=lower(email)));
alter table immoai_private.approved_emails enable row level security;
revoke all on immoai_private.approved_emails from public, anon, authenticated;
insert into immoai_private.approved_emails(email) values ('immoai.business@gmail.com') on conflict do nothing;
create or replace function immoai_private.pilot_allowed()
returns boolean language sql stable security definer set search_path = ''
as $$ select auth.uid() is not null and exists (
 select 1 from auth.users u where u.id=auth.uid() and u.email_confirmed_at is not null
 and coalesce(u.is_anonymous,false)=false and
 (exists(select 1 from immoai_private.members m where m.user_id=u.id)
 or exists(select 1 from immoai_private.approved_emails e where e.email=lower(u.email)))
) $$;
revoke all on function immoai_private.pilot_allowed() from public, anon;
grant execute on function immoai_private.pilot_allowed() to authenticated;