-- Daily LLM analysis counts (THREAT_MODEL T2). Counting on scans let anyone reset both daily
-- caps by deleting a project: its scans, and their counts, went with it.
-- Deliberately NO foreign keys: these rows must outlive the project and the account.
-- The daily prune deletes them after about two days. Counts and ids only.
--   total      every analysis (the global cap)
--   free       analyses on the Free plan (keeps part of the global cap for Pro)
--   user       key = users.id
--   free_zone  key = Cloudflare zone id, Free plan only (several accounts, one site)
create table analysis_usage (
  day        date not null,               -- UTC day
  scope      text not null,
  key        text not null default '',
  used       integer not null check (used > 0),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  primary key (day, scope, key),
  constraint analysis_usage_scope_valid check (scope in ('total', 'free', 'user', 'free_zone')),
  constraint analysis_usage_key_format check (
    case scope
      when 'user'      then key ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
      when 'free_zone' then key ~ '^[0-9a-f]{32}$'
      else key = ''
    end
  )
);
create trigger analysis_usage_updated_at before update on analysis_usage
  for each row execute function set_updated_at();

alter table analysis_usage enable row level security;
-- No policies on purpose (init migration).
do $$
begin
  if exists (select 1 from pg_roles where rolname = 'anon') then
    revoke all on table analysis_usage from anon;
  end if;
  if exists (select 1 from pg_roles where rolname = 'authenticated') then
    revoke all on table analysis_usage from authenticated;
  end if;
end;
$$;
