-- FIXTURE: invoicing app. Planted issues are listed in evals/fixture-agents.yaml.
create table public.profiles (
  id uuid primary key references auth.users(id),
  full_name text,
  role text not null default 'member',
  credits int not null default 10
);
alter table public.profiles enable row level security;
create policy "read own profile" on public.profiles for select using (auth.uid() = id);
create policy "update own profile" on public.profiles for update using (auth.uid() = id);

create table public.invoices (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references auth.users(id),
  customer_email text,
  amount_cents int not null,
  pdf_path text
);
alter table public.invoices enable row level security;
create policy "signed in users read invoices" on public.invoices for select using (auth.uid() is not null);
create policy "owners write invoices" on public.invoices for insert with check (auth.uid() = owner_id);

create table public.documents (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references auth.users(id),
  title text,
  is_public boolean not null default false
);
alter table public.documents enable row level security;
create policy "read public or own documents" on public.documents for select
  using (is_public or auth.uid() = owner_id);

create table public.teams (id uuid primary key default gen_random_uuid(), name text);
alter table public.teams enable row level security;
create table public.team_members (
  team_id uuid references public.teams(id),
  user_id uuid references auth.users(id),
  member_role text not null default 'member',
  primary key (team_id, user_id)
);
alter table public.team_members enable row level security;
create policy "join a team" on public.team_members for insert with check (auth.uid() = user_id);

create function public.delete_account(target uuid) returns void
language plpgsql security definer as $$
begin
  delete from auth.users where id = target;
end;
$$;
grant execute on function public.delete_account(uuid) to anon, authenticated;

insert into storage.buckets (id, name, public) values ('invoice-pdfs', 'invoice-pdfs', true);
insert into storage.buckets (id, name, public) values ('avatars', 'avatars', true);
