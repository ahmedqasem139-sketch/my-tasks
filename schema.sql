create table public.docs (
  user_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  path text not null check (length(path) between 1 and 200),
  data jsonb not null check (length(data::text) < 200000),
  updated_at timestamptz not null default now(),
  primary key (user_id, path)
);
alter table public.docs enable row level security;
revoke all on public.docs from anon;
grant select, insert, update, delete on public.docs to authenticated;
create policy "own docs" on public.docs for all to authenticated
  using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);

create function public.docs_touch() returns trigger language plpgsql set search_path = '' as $$
begin new.updated_at = clock_timestamp(); return new; end $$;
create trigger docs_touch before insert or update on public.docs
  for each row execute function public.docs_touch();

create function public.patch_doc(p text, d jsonb) returns timestamptz
language sql security invoker set search_path = '' as $$
  update public.docs set data = data || d where path = p and user_id = (select auth.uid()) returning updated_at
$$;
revoke all on function public.patch_doc(text, jsonb) from public, anon;
grant execute on function public.patch_doc(text, jsonb) to authenticated;

alter publication supabase_realtime add table public.docs;
