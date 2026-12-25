create or replace function immoai_private.reserve_ai(p_user uuid)
returns boolean language plpgsql security definer set search_path = ''
as $$
begin
  if p_user is null or not exists(
    select 1 from auth.users u where u.id=p_user and u.email_confirmed_at is not null and coalesce(u.is_anonymous,false)=false
    and (exists(select 1 from immoai_private.members m where m.user_id=u.id)
      or exists(select 1 from immoai_private.approved_emails e where e.email=lower(u.email)))
  ) then return false; end if;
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