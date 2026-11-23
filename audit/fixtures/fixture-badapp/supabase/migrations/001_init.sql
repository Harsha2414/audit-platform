create table public.profiles (id uuid primary key, email text, is_admin boolean);
alter table public.profiles enable row level security;
create policy "anyone can update profiles" on public.profiles for update using (true);
create table public.orders (id uuid primary key, user_id uuid, total int);
create table public.posts (id uuid primary key, body text);
alter table public.posts enable row level security;
create policy "public read posts" on public.posts for select using (true);
create table public.messages (id uuid primary key, user_id uuid, body text);
alter table public.messages enable row level security;
create policy "logged in can read messages" on public.messages for select to authenticated using (auth.role() = 'authenticated');
-- SAFE look-alikes (real-repo noise, 2026-11-23): helper-function membership check; member-wide catalog
create table public.team_chat (id uuid primary key, body text);
alter table public.team_chat enable row level security;
create policy "members read chat" on public.team_chat for select to authenticated using (public.is_member(id));
create table public.catalog (id uuid primary key, name text);
alter table public.catalog enable row level security;
create policy "signed in read catalog" on public.catalog for select to authenticated using (true);
create table public.comments (id uuid primary key, post_id uuid, body text);
alter table public.comments enable row level security;
create policy "read comments of visible posts" on public.comments for select to authenticated
  using (exists (select 1 from public.posts p where p.id = post_id));
