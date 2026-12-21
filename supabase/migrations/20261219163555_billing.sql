-- M9 billing (DECISIONS #58). One Stripe customer per user, created by POST /billing/checkout.
-- The subscription columns are written only by the signed Stripe webhook, which re-reads the
-- customer's subscriptions from Stripe; nothing from the browser ever sets them.
-- pro_until is the entitlement, computed in code from the subscription (billing/entitlement.ts):
--   active / trialing  → current period end (+2 days for renewal-webhook latency; none if cancelling)
--   past_due           → start of the unpaid period + 7 days (failed-payment grace)
--   anything else      → null (free)
-- "Is this user on Pro?" is then just pro_until > now(), in code and in SQL (the poller).
alter table users
  add column stripe_customer_id     text unique
    constraint users_stripe_customer_id_format check (stripe_customer_id ~ '^cus_[A-Za-z0-9]{1,250}$'),
  add column stripe_subscription_id text
    constraint users_stripe_subscription_id_format check (stripe_subscription_id ~ '^sub_[A-Za-z0-9]{1,250}$'),
  add column subscription_status    text
    constraint users_subscription_status_valid check (subscription_status in
      ('incomplete', 'incomplete_expired', 'trialing', 'active', 'past_due', 'canceled', 'unpaid', 'paused')),
  add column current_period_end     timestamptz,
  add column cancel_at_period_end   boolean not null default false,
  add column pro_until              timestamptz;

-- Stripe webhook idempotency: an event id seen before is acknowledged without re-processing.
-- Insert-only (no updated_at). No user reference and no payload: ids, type and times only.
create table stripe_events (
  id                text primary key check (id ~ '^evt_[A-Za-z0-9]{1,250}$'),
  type              text not null check (length(type) <= 100),
  stripe_created_at timestamptz not null,
  processed_at      timestamptz not null default now()
);
-- The daily prune deletes ids older than 30 days (Stripe stops retrying after 3).
create index stripe_events_processed_at_idx on stripe_events (processed_at);

alter table stripe_events enable row level security;
-- No policies on purpose (init migration).
do $$
begin
  if exists (select 1 from pg_roles where rolname = 'anon') then
    revoke all on table stripe_events from anon;
  end if;
  if exists (select 1 from pg_roles where rolname = 'authenticated') then
    revoke all on table stripe_events from authenticated;
  end if;
end;
$$;
