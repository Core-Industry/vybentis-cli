create table public.notes (id uuid primary key, user_id uuid not null, body text);
alter table public.notes enable row level security;
alter table public.notes force row level security;
create policy own_notes on public.notes for select using (auth.uid() = user_id);

create function public.owner_notes()
returns setof public.notes
language sql
security definer
set search_path = ''
as $$ select * from public.notes where user_id = (select auth.uid()) $$;
