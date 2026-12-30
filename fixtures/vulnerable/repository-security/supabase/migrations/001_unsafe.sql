create table public.notes (id uuid primary key, body text);

create policy public_notes on public.notes for select using (true);

create function public.owner_notes()
returns setof public.notes
language sql
security definer
as $$ select * from public.notes $$;
