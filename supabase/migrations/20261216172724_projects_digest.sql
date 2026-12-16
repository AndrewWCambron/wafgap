-- M6: the weekly digest issue per project, and the week (its Monday, UTC) it last posted for,
-- so a retried or replayed digest_project job doesn't post twice. Read with the project by id.
alter table projects
  add column digest_issue_number integer,
  add column digest_last_week date;
