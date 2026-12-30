create table public.teams (
  id uuid primary key,
  owner_id uuid not null
);

alter table public.teams enable row level security;
alter table public.teams force row level security;

create policy "owners read teams" on public.teams
for select to authenticated
using ((select auth.uid()) = owner_id);

create function public.team_count()
returns bigint
language sql
security definer
set search_path = ''
as $$ select count(*) from public.teams $$;
