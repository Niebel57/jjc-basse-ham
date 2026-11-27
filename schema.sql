-- JJC Basse-Ham — base de données Supabase
-- À coller en entier dans Supabase > SQL Editor, puis « Run ».

-- 1. Profils (un par compte email/mot de passe) ------------------------------
create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null default '',
  email text,
  phone text default '',
  requested_role text default 'Élève',
  role text not null default 'eleve' check (role in ('eleve','parent','entraineur','admin')),
  status text not null default 'pending' check (status in ('pending','approved','refused')),
  discipline text default 'Judo',
  grade text default 'Non précisé',
  created_at timestamptz not null default now()
);

create table public.courses (
  id uuid primary key default gen_random_uuid(),
  weekday int not null check (weekday between 1 and 7),
  start_time time not null,
  end_time time,
  title text not null,
  subtitle text default '',
  discipline text not null default 'Judo',
  grp text not null default 'Ados & adultes'
);

create table public.events (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  type text not null default 'Compétition',
  starts_at timestamptz not null,
  place text default ''
);

create table public.news (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  body text default '',
  link text default '',
  created_at timestamptz not null default now()
);

create table public.attendances (
  id uuid primary key default gen_random_uuid(),
  kind text not null check (kind in ('course','event')),
  ref_id uuid not null,
  on_date date not null,
  user_id uuid not null references auth.users(id) on delete cascade,
  person_name text not null,
  unique (user_id, kind, ref_id, on_date, person_name)
);

-- 2. Fonctions de droits -------------------------------------------------------
create function public.is_member() returns boolean language sql security definer stable set search_path = public as
$$ select exists (select 1 from profiles where id = auth.uid() and status = 'approved') $$;

create function public.is_staff() returns boolean language sql security definer stable set search_path = public as
$$ select exists (select 1 from profiles where id = auth.uid() and status = 'approved' and role in ('admin','entraineur')) $$;

create function public.is_admin() returns boolean language sql security definer stable set search_path = public as
$$ select exists (select 1 from profiles where id = auth.uid() and status = 'approved' and role = 'admin') $$;

-- 3. Création automatique du profil à l’inscription -----------------------------
create function public.handle_new_user() returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles (id, email, full_name, phone, requested_role, discipline, grade, role)
  values (
    new.id, new.email,
    coalesce(new.raw_user_meta_data->>'full_name', ''),
    coalesce(new.raw_user_meta_data->>'phone', ''),
    coalesce(new.raw_user_meta_data->>'requested_role', 'Élève'),
    coalesce(new.raw_user_meta_data->>'discipline', 'Judo'),
    coalesce(new.raw_user_meta_data->>'grade', 'Non précisé'),
    case when new.raw_user_meta_data->>'requested_role' like 'Parent%' then 'parent' else 'eleve' end
  );
  return new;
end $$;

create trigger on_auth_user_created after insert on auth.users
  for each row execute function public.handle_new_user();

-- Un utilisateur ne peut jamais changer lui-même son rôle, son statut ou son email.
create function public.protect_profile() returns trigger language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is not null and not public.is_admin() then
    new.role := old.role; new.status := old.status; new.email := old.email;
  end if;
  return new;
end $$;

create trigger protect_profile before update on public.profiles
  for each row execute function public.protect_profile();

-- 4. Règles d’accès (Row Level Security) ----------------------------------------
alter table public.profiles enable row level security;
alter table public.courses enable row level security;
alter table public.events enable row level security;
alter table public.news enable row level security;
alter table public.attendances enable row level security;

create policy "profil: lecture" on public.profiles for select to authenticated
  using (id = auth.uid() or public.is_admin());
create policy "profil: modification" on public.profiles for update to authenticated
  using (id = auth.uid() or public.is_admin()) with check (id = auth.uid() or public.is_admin());

create policy "cours: lecture" on public.courses for select to authenticated using (public.is_member());
create policy "cours: ecriture" on public.courses for all to authenticated using (public.is_staff()) with check (public.is_staff());
create policy "evenements: lecture" on public.events for select to authenticated using (public.is_member());
create policy "evenements: ecriture" on public.events for all to authenticated using (public.is_staff()) with check (public.is_staff());
create policy "actus: lecture" on public.news for select to authenticated using (public.is_member());
create policy "actus: ecriture" on public.news for all to authenticated using (public.is_staff()) with check (public.is_staff());

create policy "presences: lecture" on public.attendances for select to authenticated using (public.is_member());
create policy "presences: ajout" on public.attendances for insert to authenticated
  with check (user_id = auth.uid() and public.is_member());
create policy "presences: suppression" on public.attendances for delete to authenticated
  using (user_id = auth.uid() or public.is_staff());

-- Liste des élèves visible par les membres : nom, discipline et ceinture uniquement (jamais email ni téléphone).
create view public.members_public as
  select id, full_name, grade, discipline from public.profiles
  where status = 'approved' and public.is_member();
revoke all on public.members_public from anon;
grant select on public.members_public to authenticated;

-- 5. Cours de départ (lundi) ---------------------------------------------------
insert into public.courses (weekday, start_time, end_time, title, subtitle, discipline, grp) values
 (1, '18:00', '19:00', 'Mini-poussins & poussins', 'Nés en 2017–2020', 'Judo', 'Enfants 6–9 ans'),
 (1, '19:30', '21:00', 'Ados & adultes', 'Tous grades, préparation compétition', 'Judo', 'Ados & adultes');
