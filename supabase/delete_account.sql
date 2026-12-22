-- Run once in your existing Marvel tracker Supabase project's SQL Editor.
-- Keeps only a one-way recovery-username hash to prevent a deleted profile
-- being recreated by an older device. No watch progress is retained here.
begin;
create table if not exists public.marvel_deleted_profiles (
  handle_hash bytea primary key
);
alter table public.marvel_deleted_profiles enable row level security;
revoke all on table public.marvel_deleted_profiles from public, anon, authenticated;

create or replace function public.watch_delete(p_handle text)
returns jsonb language plpgsql security definer set search_path='' as $$
declare v_hash bytea;
begin
  if p_handle is null or p_handle !~ '^[a-z0-9_-]{2,24}-[a-f0-9]{32}$' then raise exception 'Invalid recovery username'; end if;
  perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_handle,0));
  v_hash := pg_catalog.sha256(pg_catalog.convert_to(p_handle,'UTF8'));
  insert into public.marvel_deleted_profiles(handle_hash) values(v_hash) on conflict do nothing;
  delete from public.marvel_watch_profiles where handle_hash=v_hash;
  return jsonb_build_object('deleted', true);
end $$;

create or replace function public.watch_create(p_handle text,p_state jsonb)
returns jsonb language plpgsql security definer set search_path='' as $$
declare v_rev bigint; v_hash bytea;
begin
  if p_handle is null or p_handle !~ '^[a-z0-9_-]{2,24}-[a-f0-9]{32}$' then raise exception 'Invalid recovery username'; end if;
  if p_state is null or jsonb_typeof(p_state)<>'object' or octet_length(p_state::text)>65536 then raise exception 'Invalid profile state'; end if;
  perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_handle,0));
  v_hash := pg_catalog.sha256(pg_catalog.convert_to(p_handle,'UTF8'));
  if exists(select 1 from public.marvel_deleted_profiles where handle_hash=v_hash) then return jsonb_build_object('deleted',true); end if;
  insert into public.marvel_watch_profiles(handle_hash,state)
  values(v_hash,p_state) on conflict(handle_hash) do nothing returning revision into v_rev;
  if v_rev is null then return jsonb_build_object('conflict',true); end if;
  return jsonb_build_object('revision',v_rev);
end $$;

create or replace function public.watch_load(p_handle text)
returns jsonb language plpgsql security definer set search_path='' as $$
declare v_state jsonb; v_rev bigint; v_hash bytea;
begin
  if p_handle is null or p_handle !~ '^[a-z0-9_-]{2,24}-[a-f0-9]{32}$' then return null; end if;
  v_hash := pg_catalog.sha256(pg_catalog.convert_to(p_handle,'UTF8'));
  if exists(select 1 from public.marvel_deleted_profiles where handle_hash=v_hash) then return jsonb_build_object('deleted',true); end if;
  select state,revision into v_state,v_rev from public.marvel_watch_profiles where handle_hash=v_hash;
  if not found then return null; end if;
  return jsonb_build_object('state',v_state,'revision',v_rev);
end $$;

create or replace function public.watch_save(p_handle text,p_state jsonb,p_revision bigint)
returns jsonb language plpgsql security definer set search_path='' as $$
declare v_rev bigint; v_hash bytea;
begin
  if p_handle is null or p_handle !~ '^[a-z0-9_-]{2,24}-[a-f0-9]{32}$' then raise exception 'Invalid recovery username'; end if;
  if p_state is null or jsonb_typeof(p_state)<>'object' or octet_length(p_state::text)>65536 then raise exception 'Invalid profile state'; end if;
  perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_handle,0));
  v_hash := pg_catalog.sha256(pg_catalog.convert_to(p_handle,'UTF8'));
  if exists(select 1 from public.marvel_deleted_profiles where handle_hash=v_hash) then return jsonb_build_object('deleted',true); end if;
  update public.marvel_watch_profiles set state=p_state,revision=revision+1,updated_at=now()
  where handle_hash=v_hash and revision=p_revision returning revision into v_rev;
  if v_rev is null then return jsonb_build_object('conflict',true); end if;
  return jsonb_build_object('revision',v_rev);
end $$;

revoke all on function public.watch_delete(text) from public, anon, authenticated;
revoke all on function public.watch_create(text,jsonb) from public, anon, authenticated;
revoke all on function public.watch_load(text) from public, anon, authenticated;
revoke all on function public.watch_save(text,jsonb,bigint) from public, anon, authenticated;
grant execute on function public.watch_delete(text) to anon,authenticated;
grant execute on function public.watch_create(text,jsonb) to anon,authenticated;
grant execute on function public.watch_load(text) to anon,authenticated;
grant execute on function public.watch_save(text,jsonb,bigint) to anon,authenticated;
commit;
