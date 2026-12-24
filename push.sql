create extension if not exists pg_cron;
create extension if not exists pg_net;
create schema if not exists private;
revoke all on schema private from public, anon, authenticated;

create table public.push_subs (
  endpoint text primary key check (length(endpoint) < 1000 and endpoint ~ '^https://([a-z0-9.-]+\.push\.apple\.com|fcm\.googleapis\.com|[a-z0-9.-]+\.push\.services\.mozilla\.com|[a-z0-9.-]+\.notify\.windows\.com)/'),
  user_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  p256dh text not null check (length(p256dh) < 200),
  auth text not null check (length(auth) < 100),
  created_at timestamptz not null default now()
);
alter table public.push_subs enable row level security;
revoke all on public.push_subs from anon;
grant select, insert, update, delete on public.push_subs to authenticated;
create policy "own subs" on public.push_subs for all to authenticated
  using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);

create table private.push_keys (id int primary key default 1 check (id = 1), pub text not null, jwk jsonb not null);
create table private.push_log (user_id uuid not null references auth.users(id) on delete cascade, key text not null, at timestamptz not null default now(), primary key (user_id, key));
create table private.push_tests (id bigint generated always as identity primary key, user_id uuid not null references auth.users(id) on delete cascade, at timestamptz not null default now());

-- a stored date that is not a real one gives null instead of stopping everybody's reminders
create function private.riyadh(d text, t text) returns timestamptz language plpgsql stable set search_path = '' as $$
begin return (d || ' ' || t)::timestamp at time zone 'Asia/Riyadh'; exception when others then return null; end $$;
create function private.num(j jsonb) returns numeric language sql immutable set search_path = '' as $$
  select case when jsonb_typeof(j) = 'number' then (j #>> '{}')::numeric else 0 end $$;

create function private.push_items() returns table (user_id uuid, key text, title text, body text)
language sql stable set search_path = '' as $$
  with t as (
    select d.user_id, d.path, left(d.data->>'text', 200) as txt, coalesce(d.data->>'due','') as due,
      coalesce(nullif(d.data->>'end',''), d.data->>'due', '') as last, coalesce(d.data->>'time','') as tm,
      coalesce(d.data->>'seen','') as seen, private.num(d.data->'snooze') as snooze
    from public.docs d
    where d.path like 'tasks/%' and d.data->>'done' = 'false' and private.num(d.data->'del') = 0
      and exists (select 1 from public.push_subs s where s.user_id = d.user_id)
  ), r as (
    select t.*, private.riyadh(due, tm) as start,
      case when snooze > 0 and snooze < 4e12 then to_timestamp(snooze / 1000) else private.riyadh(due, tm) end as at
    from t where due <> '' and tm <> '' and seen <> due || ' ' || tm
  )
  select r.user_id, r.path || '|' || due || ' ' || tm || '|' || snooze, txt,
    'تذكير الساعة ' || to_char(start at time zone 'Asia/Riyadh', 'FMHH12:MI') || case when extract(hour from start at time zone 'Asia/Riyadh') < 12 then ' ص' else ' م' end
  from r where at <= now() and at > now() - interval '30 minutes'
  union all
  select c.user_id, 'digest|' || c.today, 'صباح الخير مهندس أحمد',
    case when c.n = 0 then 'ما عندك مهام لليوم' else 'مهام اليوم: ' || c.n end || case when c.l > 0 then '، والمتأخرة: ' || c.l else '' end
  from (
    select t.user_id, x.today, count(*) filter (where due <= x.today and last >= x.today) as n, count(*) filter (where last < x.today) as l
    from t cross join (select to_char(now() at time zone 'Asia/Riyadh', 'YYYY-MM-DD') as today) x
    where due <> '' group by 1, 2
  ) c
  where c.n + c.l > 0 and (now() at time zone 'Asia/Riyadh')::time >= '08:00' and (now() at time zone 'Asia/Riyadh')::time < '08:30'
  union all
  select p.user_id, 'test|' || p.id, 'الإشعارات شغّالة', 'بيوصلك التذكير حتى والتطبيق مقفل'
  from private.push_tests p where p.at > now() - interval '10 minutes'
$$;

create function private.push_pending() returns boolean language sql stable set search_path = '' as $$
  select exists (select 1 from private.push_items() i where not exists (select 1 from private.push_log l where l.user_id = i.user_id and l.key = i.key))
$$;

-- only the sending function may use these; each notification is handed out once
create function public.push_take() returns table (endpoint text, p256dh text, auth text, title text, body text, tag text)
language sql volatile security definer set search_path = '' as $$
  with i as materialized (select * from private.push_items()),
  n as (insert into private.push_log (user_id, key) select i.user_id, i.key from i on conflict do nothing returning user_id, key)
  select s.endpoint, s.p256dh, s.auth, i.title, i.body, i.key
  from n join i on i.user_id = n.user_id and i.key = n.key join public.push_subs s on s.user_id = n.user_id
$$;
create function public.push_gone(e text) returns void language sql volatile security definer set search_path = '' as $$
  delete from public.push_subs where endpoint = e $$;
create function public.push_key(new_pub text, new_jwk jsonb) returns table (pub text, jwk jsonb)
language plpgsql volatile security definer set search_path = '' as $$
begin
  if new_pub is not null then insert into private.push_keys (pub, jwk) values (new_pub, new_jwk) on conflict (id) do nothing; end if;
  return query select k.pub, k.jwk from private.push_keys k;
end $$;
revoke all on function public.push_take(), public.push_gone(text), public.push_key(text, jsonb) from public, anon, authenticated;
grant execute on function public.push_take(), public.push_gone(text), public.push_key(text, jsonb) to service_role;

-- the signed-in person asks for one test notification to their own devices
create function public.push_test() returns void language sql volatile security definer set search_path = '' as $$
  insert into private.push_tests (user_id) select (select auth.uid()) where (select auth.uid()) is not null
    and (select count(*) from private.push_tests where user_id = (select auth.uid()) and at > now() - interval '1 hour') < 10 $$;
revoke all on function public.push_test() from public, anon;
grant execute on function public.push_test() to authenticated;

select cron.schedule('push-reminders', '* * * * *', $$select net.http_post(url := 'https://imfpiohmqtkwhtfqpvfz.supabase.co/functions/v1/push', body := '{}'::jsonb, timeout_milliseconds := 20000) where private.push_pending()$$);
select cron.schedule('push-cleanup', '17 0 * * *', $$delete from cron.job_run_details where end_time < now() - interval '3 days'; delete from private.push_log where at < now() - interval '60 days'; delete from private.push_tests where at < now() - interval '2 days'$$);
