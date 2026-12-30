create table public.teams (
  id uuid primary key,
  owner_id uuid not null
);

create function public.team_count()
returns bigint
language sql
security definer
as $$ select count(*) from public.teams $$;
