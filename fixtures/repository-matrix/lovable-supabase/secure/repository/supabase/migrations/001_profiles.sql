create table public.profiles (
  id uuid primary key,
  owner_id uuid not null
);

alter table public.profiles enable row level security;
alter table public.profiles force row level security;

create policy "owners read profiles" on public.profiles
for select to authenticated
using ((select auth.uid()) = owner_id);

create policy "owners create profiles" on public.profiles
for insert to authenticated
with check ((select auth.uid()) = owner_id);
