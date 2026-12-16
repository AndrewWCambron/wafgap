-- M6: GitHub Issues for likely_exposed findings are on by default; a project can turn them off.
-- Read once per notify_finding job (project already loaded by id), so no index.
-- Adding a column with a constant default is metadata-only (no table rewrite, no long lock).
alter table projects
  add column github_issues_enabled boolean not null default true;
