-- M7: the weekly digest by email, one per user (DECISIONS #49). On by default; turned off from
-- /account or with the one-click unsubscribe link. email_digest_last_week is the week (its Monday,
-- UTC) last sent, so a retried or replayed digest_email job doesn't send twice. The address itself
-- is never stored: the job reads it from Clerk at send time.
alter table users
  add column email_digest_enabled boolean not null default true,
  add column email_digest_last_week date;
