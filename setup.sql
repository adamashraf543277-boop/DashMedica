-- Dashmedica database setup. Paste all of this into Supabase > SQL Editor > Run.

create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text,
  role text not null default 'visitor' check (role in ('visitor','staff','manager','admin')),
  created_at timestamptz default now()
);

create or replace function public.my_role() returns text
language sql security definer set search_path = public stable as $$
  select coalesce((select role from public.profiles where id = auth.uid()), 'guest')
$$;

create or replace function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles (id, email) values (new.id, lower(new.email));
  return new;
end $$;

create trigger on_auth_user_created after insert on auth.users
for each row execute function public.handle_new_user();

create table public.content (
  key text primary key,
  data jsonb not null,
  updated_at timestamptz default now()
);

create table public.certificates (
  id bigint generated always as identity primary key,
  serial text unique not null,
  holder_name text not null,
  holder_email text,
  kind text,
  cert_type text not null,
  birth_date date,
  issue_date date,
  expiry_date date not null,
  created_at timestamptz default now()
);

create table public.appointments (
  id bigint generated always as identity primary key,
  email text not null,
  appt_date date not null,
  appt_time text,
  service text
);

create table public.assignments (
  id bigint generated always as identity primary key,
  email text not null,
  title text not null,
  due date,
  done boolean not null default false
);

create table public.applications (
  id bigint generated always as identity primary key,
  email text,
  data jsonb not null,
  created_at timestamptz default now()
);

alter table public.profiles enable row level security;
alter table public.content enable row level security;
alter table public.certificates enable row level security;
alter table public.appointments enable row level security;
alter table public.assignments enable row level security;
alter table public.applications enable row level security;

-- profiles
create policy "read own or staff-level" on public.profiles for select
  using (id = auth.uid() or public.my_role() in ('manager','admin'));
create policy "admin sets roles" on public.profiles for update
  using (public.my_role() = 'admin') with check (public.my_role() = 'admin');

-- public site content: everyone reads, only admin writes
create policy "anyone reads content" on public.content for select using (true);
create policy "admin writes content" on public.content for insert with check (public.my_role() = 'admin');
create policy "admin updates content" on public.content for update using (public.my_role() = 'admin') with check (public.my_role() = 'admin');
create policy "admin deletes content" on public.content for delete using (public.my_role() = 'admin');

-- certificates, appointments, assignments: a person sees their own, managers and admins see all
create policy "read certificates" on public.certificates for select
  using (lower(holder_email) = lower(coalesce(auth.jwt() ->> 'email','')) or public.my_role() in ('manager','admin'));
create policy "write certificates" on public.certificates for all
  using (public.my_role() in ('manager','admin')) with check (public.my_role() in ('manager','admin'));

create policy "read appointments" on public.appointments for select
  using (lower(email) = lower(coalesce(auth.jwt() ->> 'email','')) or public.my_role() in ('manager','admin'));
create policy "write appointments" on public.appointments for all
  using (public.my_role() in ('manager','admin')) with check (public.my_role() in ('manager','admin'));

create policy "read assignments" on public.assignments for select
  using (lower(email) = lower(coalesce(auth.jwt() ->> 'email','')) or public.my_role() in ('manager','admin'));
create policy "manage assignments" on public.assignments for all
  using (public.my_role() in ('manager','admin')) with check (public.my_role() in ('manager','admin'));
create policy "mark own assignment done" on public.assignments for update
  using (lower(email) = lower(coalesce(auth.jwt() ->> 'email',''))) with check (lower(email) = lower(coalesce(auth.jwt() ->> 'email','')));
revoke update on public.assignments from authenticated;
grant update (done) on public.assignments to authenticated;

-- applications: anyone can send one, only managers and admins read them
create policy "anyone sends application" on public.applications for insert with check (true);
create policy "staff read applications" on public.applications for select
  using (public.my_role() in ('manager','admin'));

-- public certificate check: needs serial number + birth date + expiry date
create or replace function public.verify_certificate(p_serial text, p_birth date, p_expiry date)
returns table (serial text, holder_name text, kind text, cert_type text, issue_date date, expiry_date date)
language sql security definer set search_path = public stable as $$
  select c.serial, c.holder_name, c.kind, c.cert_type, c.issue_date, c.expiry_date
  from public.certificates c
  where lower(c.serial) = lower(p_serial) and c.birth_date = p_birth and c.expiry_date = p_expiry
$$;
grant execute on function public.verify_certificate(text, date, date) to anon, authenticated;

-- AFTER you create your own account on the site, make yourself admin (put your email in):
-- update public.profiles set role = 'admin' where email = 'your-email@example.com';
