-- WAFGap initial schema.
-- Source of truth for the database. Never edit an applied migration; add a new one.
-- Enum-like columns use text + CHECK so values can evolve without ALTER TYPE.

-- gen_random_uuid() is built into Postgres 13+, so no extension is needed.

-- ---------------------------------------------------------------------------
-- updated_at helper
-- ---------------------------------------------------------------------------
create or replace function set_updated_at() returns trigger
language plpgsql as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

-- ---------------------------------------------------------------------------
-- users: one row per Clerk user. Created lazily on first authenticated request.
-- ---------------------------------------------------------------------------
create table users (
  id              uuid primary key default gen_random_uuid(),
  clerk_user_id   text not null unique,
  github_login    text,
  created_at      timestamptz not null default now(),
  updated_at      timestamptz not null default now()
);
create trigger users_updated_at before update on users
  for each row execute function set_updated_at();

-- ---------------------------------------------------------------------------
-- github_installations: links a GitHub App installation to the user who installed it.
-- ---------------------------------------------------------------------------
create table github_installations (
  id                      uuid primary key default gen_random_uuid(),
  user_id                 uuid not null references users(id) on delete cascade,
  installation_id         bigint not null unique,
  account_login           text not null,
  account_type            text not null check (account_type in ('User', 'Organization')),
  suspended_at            timestamptz,
  created_at              timestamptz not null default now(),
  updated_at              timestamptz not null default now()
);
create index github_installations_user_idx on github_installations (user_id);
create trigger github_installations_updated_at before update on github_installations
  for each row execute function set_updated_at();

-- ---------------------------------------------------------------------------
-- valid_hostnames: CHECK helper for projects.hostnames (CHECK can't use subqueries).
-- Each entry is a lowercase DNS name with at least two labels: no scheme, path, port,
-- wildcard, empty string or NULL. No duplicates. The API normalizes (lowercases) input.
-- ---------------------------------------------------------------------------
create or replace function valid_hostnames(hs text[]) returns boolean
language sql immutable
set search_path = ''
as $$
  select coalesce(bool_and(
           h is not null
           and char_length(h) <= 253
           and h ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$'
         ), false)
     and count(distinct h) = count(*)
  from unnest(hs) as h
$$;

-- ---------------------------------------------------------------------------
-- projects: one Cloudflare zone (scoped to `hostnames`) <-> one GitHub repo.
-- cf_token_ciphertext is a KMS envelope-encrypted blob. NEVER store plaintext.
-- ---------------------------------------------------------------------------
create table projects (
  id                      uuid primary key default gen_random_uuid(),
  user_id                 uuid not null references users(id) on delete cascade,
  name                    text not null check (char_length(name) between 1 and 100),
  cf_zone_id              text not null check (cf_zone_id ~ '^[a-f0-9]{32}$'),
  cf_token_ciphertext     bytea not null,
  cf_token_key_id         text not null,              -- KMS key id/alias used; 'dev-local' in development
  github_installation_id  bigint not null references github_installations(installation_id) on delete cascade,
  github_repo             text not null check (github_repo ~ '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$'),
  github_default_branch   text not null default 'main',
  -- The hostnames of the zone that belong to this repo. Events for other hosts are never ingested.
  -- No index: nothing queries projects by hostname (the filter runs in code and in the CF query).
  hostnames               text[] not null
                            constraint projects_hostnames_count
                              check (array_ndims(hostnames) = 1 and cardinality(hostnames) between 1 and 20)
                            constraint projects_hostnames_valid
                              check (valid_hostnames(hostnames)),
  framework               text not null default 'express' check (framework in ('express')),
  poll_enabled            boolean not null default true,
  slack_webhook_url       text check (slack_webhook_url is null or slack_webhook_url like 'https://hooks.slack.com/%'),
  last_polled_at          timestamptz,
  last_event_at           timestamptz,                -- ingest cursor: newest Cloudflare event datetime seen
  created_at              timestamptz not null default now(),
  updated_at              timestamptz not null default now(),
  unique (user_id, cf_zone_id, github_repo)
);
create index projects_user_idx on projects (user_id);
create index projects_poll_idx on projects (last_polled_at nulls first) where poll_enabled;
create trigger projects_updated_at before update on projects
  for each row execute function set_updated_at();

-- ---------------------------------------------------------------------------
-- findings: one per (route pattern, method, attack class). These drive LLM analysis.
-- ---------------------------------------------------------------------------
create table findings (
  id                  uuid primary key default gen_random_uuid(),
  project_id          uuid not null references projects(id) on delete cascade,
  route_pattern       text not null,                  -- e.g. /api/users/:id
  method              text not null check (method in ('GET','POST','PUT','PATCH','DELETE','HEAD','OPTIONS','ANY')),
  attack_class        text not null check (attack_class in (
                        'sqli','xss','path_traversal','command_injection','ssrf','file_inclusion',
                        'xxe','ssti','deserialization','auth_bypass','scanner_probe','other')),
  -- analysis result (null until analyzed)
  verdict             text check (verdict in ('likely_exposed','likely_handled','unclear','not_applicable')),
  confidence          text check (confidence in ('low','medium','high')),
  reasoning           text,
  suggested_fix       text,
  code_refs           jsonb not null default '[]'::jsonb,   -- [{file, startLine, endLine, note}]
  injection_suspected boolean not null default false,
  analysis_note       text,                                  -- e.g. 'cap_reached', 'validation_failed'
  analyzed_commit_sha text,
  analyzed_file_sha   text,                                  -- blob SHA of the handler file; re-analyze when it changes
  analyzed_at         timestamptz,
  model               text,
  prompt_version      text,
  -- aggregates
  event_count         integer not null default 0 check (event_count >= 0),
  first_seen          timestamptz not null,
  last_seen           timestamptz not null,
  -- triage
  status              text not null default 'open' check (status in ('open','fixed','false_positive','ignored')),
  github_issue_number integer,
  notified_at         timestamptz,
  created_at          timestamptz not null default now(),
  updated_at          timestamptz not null default now(),
  unique (project_id, route_pattern, method, attack_class)
);
create index findings_list_idx on findings (project_id, last_seen desc, id desc);
create index findings_verdict_idx on findings (project_id, verdict);
create trigger findings_updated_at before update on findings
  for each row execute function set_updated_at();

-- ---------------------------------------------------------------------------
-- attack_events: raw-ish Cloudflare firewall events. Pruned after 30 days.
-- No client IPs are stored (we don't request them).
-- One request can match several rules: (ray_id, match_index) identifies one event.
-- ---------------------------------------------------------------------------
create table attack_events (
  id              bigint generated always as identity primary key,
  project_id      uuid not null references projects(id) on delete cascade,
  finding_id      uuid references findings(id) on delete set null,
  ray_id          text not null,
  match_index     integer not null default 0,
  occurred_at     timestamptz not null,
  action          text not null,                       -- block, challenge, managed_challenge, log, ...
  source          text not null,                       -- firewallManaged, firewallCustom, ratelimit, ...
  rule_id         text,
  rule_description text,
  attack_class    text not null,
  method          text,
  host            text,
  path            text not null,
  query           text check (query is null or char_length(query) <= 2048),
  user_agent      text check (user_agent is null or char_length(user_agent) <= 512),
  country         text,
  matched_route   text,                                -- null when the path matched no known route
  raw             jsonb not null default '{}'::jsonb,  -- full sanitized node from Cloudflare
  created_at      timestamptz not null default now(),
  unique (project_id, ray_id, match_index)
);
create index attack_events_list_idx on attack_events (project_id, occurred_at desc, id desc);
create index attack_events_finding_idx on attack_events (finding_id);
create index attack_events_path_idx on attack_events (project_id, path);
create index attack_events_prune_idx on attack_events (occurred_at);

-- ---------------------------------------------------------------------------
-- scans: one row per poll/analysis run. Observability + rate limiting + LLM cost tracking.
-- ---------------------------------------------------------------------------
create table scans (
  id                  uuid primary key default gen_random_uuid(),
  project_id          uuid not null references projects(id) on delete cascade,
  trigger             text not null check (trigger in ('schedule','manual')),
  status              text not null default 'queued' check (status in ('queued','running','succeeded','failed')),
  events_fetched      integer not null default 0,
  events_inserted     integer not null default 0,
  findings_touched    integer not null default 0,
  analyses_run        integer not null default 0,
  llm_input_tokens    integer not null default 0,
  llm_output_tokens   integer not null default 0,
  error               text,
  started_at          timestamptz,
  finished_at         timestamptz,
  created_at          timestamptz not null default now()
);
create index scans_project_idx on scans (project_id, created_at desc);

-- ---------------------------------------------------------------------------
-- Retention helper (called by the worker's daily prune job).
-- ---------------------------------------------------------------------------
create or replace function prune_attack_events(retention_days integer default 30)
returns integer
language plpgsql as $$
declare
  deleted integer;
begin
  delete from attack_events where occurred_at < now() - make_interval(days => retention_days);
  get diagnostics deleted = row_count;
  return deleted;
end;
$$;

-- ---------------------------------------------------------------------------
-- Lock down: only the backend (postgres / service role over a direct connection) touches data.
-- The Supabase Data API should also be disabled in the dashboard. This is defense in depth.
-- ---------------------------------------------------------------------------
alter table users                enable row level security;
alter table github_installations enable row level security;
alter table projects             enable row level security;
alter table findings             enable row level security;
alter table attack_events        enable row level security;
alter table scans                enable row level security;
-- No policies on purpose: with RLS enabled and no policies, the anon/authenticated roles see nothing.

-- Postgres grants EXECUTE on every new function to PUBLIC by default, and anon/authenticated
-- inherit it: revoking from those roles alone doesn't remove it. Revoke from PUBLIC, now and for
-- functions created later by this role. The default-privileges form must be global (no IN SCHEMA):
-- a per-schema entry can only add grants, never remove the built-in PUBLIC one. The owner
-- (postgres) keeps EXECUTE; so does service_role, which has its own explicit grant.
-- Supabase additionally sets per-schema default privileges that grant EXECUTE on new functions in
-- public to anon/authenticated; revoke those too.
revoke execute on all functions in schema public from public;
alter default privileges revoke execute on functions from public;
do $$
begin
  if exists (select 1 from pg_roles where rolname = 'anon') then
    alter default privileges in schema public revoke execute on functions from anon;
  end if;
  if exists (select 1 from pg_roles where rolname = 'authenticated') then
    alter default privileges in schema public revoke execute on functions from authenticated;
  end if;
end;
$$;

do $$
begin
  if exists (select 1 from pg_roles where rolname = 'anon') then
    revoke all on all tables in schema public from anon;
    revoke all on all functions in schema public from anon;
  end if;
  if exists (select 1 from pg_roles where rolname = 'authenticated') then
    revoke all on all tables in schema public from authenticated;
    revoke all on all functions in schema public from authenticated;
  end if;
end;
$$;
