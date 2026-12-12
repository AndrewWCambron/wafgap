-- M2.5: dependency exposure findings (DECISIONS #28).
-- One row per (project, CVE/GHSA ID) named by blocked managed-rule events. Deterministic: the
-- check compares the repo's lockfiles with OSV.dev ranges; no LLM. Kept separate from `findings`
-- (route x method x attack class + LLM verdict): the shapes barely overlap.

create table dependency_findings (
  id                  uuid primary key default gen_random_uuid(),
  project_id          uuid not null references projects(id) on delete cascade,
  -- Same ID shapes as analyzer extractVulnIds (normalized to upper case).
  vuln_id             text not null check (vuln_id ~ '^(CVE-(1999|20[0-9]{2})-[0-9]{4,7}|GHSA(-[2-9cfghjmpqrvwx]{4}){3})$'),
  -- Managed rules whose events named this ID. Events are listed with rule_id = any(rule_ids)
  -- (attack_events_rule_idx) instead of a foreign key: one event can name several IDs.
  rule_ids            text[] not null default '{}' check (cardinality(rule_ids) <= 50),
  -- aggregates (from newly inserted events only, in the same transaction as the events)
  event_count         integer not null default 0 check (event_count >= 0),
  first_seen          timestamptz not null,
  last_seen           timestamptz not null,
  -- check result (null until checked)
  exposure            text check (exposure in ('exposed','not_exposed','not_in_osv','no_npm_packages','no_lockfile','error')),
  exposures           jsonb not null default '[]'::jsonb,  -- [{name, installedVersion, lockfile, locations, fixedIn}]
  advisory_ids        text[] not null default '{}',        -- OSV records read (e.g. the GHSA behind a CVE)
  osv_summary         text check (char_length(osv_summary) <= 301),
  check_note          text check (char_length(check_note) <= 1000), -- 'cap_reached', warnings, redacted error kind
  checked_commit_sha  text,                                -- re-check when the default branch moves
  checked_at          timestamptz,                         -- and when the OSV data is older than 24 h
  -- triage (same values as findings)
  status              text not null default 'open' check (status in ('open','fixed','false_positive','ignored')),
  github_issue_number integer,
  notified_at         timestamptz,
  created_at          timestamptz not null default now(),
  updated_at          timestamptz not null default now(),
  -- Also serves the project_id foreign key (leading column).
  unique (project_id, vuln_id)
);
-- API list: cursor pagination on (last_seen desc, id desc) per project.
create index dependency_findings_list_idx on dependency_findings (project_id, last_seen desc, id desc);
-- API filter by exposure, and the "what is exposed" summary.
create index dependency_findings_exposure_idx on dependency_findings (project_id, exposure);
create trigger dependency_findings_updated_at before update on dependency_findings
  for each row execute function set_updated_at();

-- Events behind a dependency finding: where project_id = $1 and rule_id = any($2).
create index attack_events_rule_idx on attack_events (project_id, rule_id);

-- Lock down like every other table: RLS on with no policies; no access for anon/authenticated
-- (Supabase's default privileges grant them access to new tables in public).
alter table dependency_findings enable row level security;
do $$
begin
  if exists (select 1 from pg_roles where rolname = 'anon') then
    revoke all on table dependency_findings from anon;
  end if;
  if exists (select 1 from pg_roles where rolname = 'authenticated') then
    revoke all on table dependency_findings from authenticated;
  end if;
end;
$$;
