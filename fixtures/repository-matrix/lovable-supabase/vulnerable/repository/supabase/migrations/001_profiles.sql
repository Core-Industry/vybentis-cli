create table public.profiles (
  id uuid primary key,
  owner_id uuid not null
);

create policy "public profiles" on public.profiles
for select using (true);

create policy "public profile writes" on public.profiles
for insert with check (true);
