-- M8 (DECISIONS #57): the worker's last route-discovery summary for the project's repo, so the
-- project page can say when the repo's framework isn't supported. Written by poll_project after
-- route discovery; read with the project by id. Shape (zod-validated on write and read):
-- { checkedAt, commitSha, routes: { express, nextjs }, detected: [framework ids] }.
-- Null until a poll with events has read the repo.
alter table projects
  add column discovery jsonb,
  add constraint projects_discovery_shape
    check (discovery is null or (jsonb_typeof(discovery) = 'object' and pg_column_size(discovery) <= 8192));
