-- The global daily LLM cap (MAX_ANALYSES_GLOBAL_PER_DAY, THREAT_MODEL T2) sums
-- scans.analyses_run over today's scans across all projects. Most scans run no analyses,
-- so the partial index holds only the rows the sum needs and stays small.
-- Queries must repeat `analyses_run > 0` for Postgres to use it.
-- The per-project cap uses the existing scans_project_idx (project_id, created_at desc).
create index scans_analyses_day_idx on scans (created_at) where analyses_run > 0;
