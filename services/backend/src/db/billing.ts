/**
 * M9 billing (DECISIONS #58). The user's Stripe state, written only by the signed webhook
 * (applyStripeEvent), and the plan it entitles to (pro_until > now).
 */
import { sql, type Expression, type SqlBool } from 'kysely';
import { billingStateFrom, MAX_PROJECTS, planAt, type BillingState, type Plan, type SubscriptionSnapshot, type SubscriptionStatus } from '../billing/entitlement.js';
import type { Database } from './client.js';

export interface UserBilling {
  customerId: string | null;
  subscriptionId: string | null;
  status: SubscriptionStatus | null;
  currentPeriodEnd: Date | null;
  cancelAtPeriodEnd: boolean;
  proUntil: Date | null;
}

export async function getUserBilling(db: Database, userId: string): Promise<UserBilling | undefined> {
  const r = await db
    .selectFrom('users')
    .select(['stripe_customer_id', 'stripe_subscription_id', 'subscription_status', 'current_period_end', 'cancel_at_period_end', 'pro_until'])
    .where('id', '=', userId)
    .executeTakeFirst();
  if (!r) return undefined;
  return {
    customerId: r.stripe_customer_id,
    subscriptionId: r.stripe_subscription_id,
    status: r.subscription_status as SubscriptionStatus | null,
    currentPeriodEnd: r.current_period_end,
    cancelAtPeriodEnd: r.cancel_at_period_end,
    proUntil: r.pro_until,
  };
}

export async function userPlan(db: Database, userId: string, now: Date): Promise<Plan> {
  const r = await db.selectFrom('users').select('pro_until').where('id', '=', userId).executeTakeFirst();
  return planAt(r?.pro_until ?? null, now);
}

/** The plan of the project's owner. Scoped by project id (jobs and project routes already own it). */
export async function projectPlan(db: Database, projectId: string, now: Date): Promise<Plan> {
  const r = await db
    .selectFrom('projects as p')
    .innerJoin('users as u', 'u.id', 'p.user_id')
    .select('u.pro_until')
    .where('p.id', '=', projectId)
    .executeTakeFirst();
  return planAt(r?.pro_until ?? null, now);
}

/**
 * The user's Stripe customer, created on first use with the user row locked, so two concurrent
 * checkouts can't make two customers (Stripe's idempotency key covers retries of the create).
 */
export async function ensureStripeCustomer(db: Database, userId: string, create: () => Promise<string>): Promise<string> {
  return db.transaction().execute(async (trx) => {
    const r = await trx.selectFrom('users').select('stripe_customer_id').where('id', '=', userId).forUpdate().executeTakeFirstOrThrow();
    if (r.stripe_customer_id) return r.stripe_customer_id;
    const id = await create();
    await trx.updateTable('users').set({ stripe_customer_id: id }).where('id', '=', userId).execute();
    return id;
  });
}

export async function stripeEventSeen(db: Database, eventId: string): Promise<boolean> {
  return (await db.selectFrom('stripe_events').select('id').where('id', '=', eventId).executeTakeFirst()) !== undefined;
}

export type StripeEventOutcome = 'synced' | 'duplicate' | 'unknown_customer';

/**
 * One handled webhook event, in one transaction: lock the customer's user row, re-read ALL of the
 * customer's subscriptions from Stripe, store the resulting state and record the event id.
 * - Re-reading (rather than trusting the event's payload) makes the stored state Stripe's current
 *   state whatever order events arrive in; the row lock serializes concurrent deliveries.
 * - A Stripe failure throws and rolls back, the event id isn't recorded, Stripe retries.
 * - An event id recorded by a concurrent delivery makes this one a duplicate (state is still fresh).
 */
export async function applyStripeEvent(
  db: Database,
  event: { id: string; type: string; created: Date; customerId: string },
  listSubscriptions: (customerId: string) => Promise<SubscriptionSnapshot[]>,
): Promise<{ outcome: StripeEventOutcome; userId: string | null; state: BillingState | null }> {
  return db.transaction().execute(async (trx) => {
    const user = await trx.selectFrom('users').select('id').where('stripe_customer_id', '=', event.customerId).forUpdate().executeTakeFirst();
    const recorded = await trx
      .insertInto('stripe_events')
      .values({ id: event.id, type: event.type, stripe_created_at: event.created })
      .onConflict((oc) => oc.column('id').doNothing())
      .returning('id')
      .executeTakeFirst();
    if (!recorded) return { outcome: 'duplicate', userId: user?.id ?? null, state: null };
    // A customer we don't know: a deleted account, or not ours. Acknowledged, nothing to change.
    if (!user) return { outcome: 'unknown_customer', userId: null, state: null };
    const state = billingStateFrom(await listSubscriptions(event.customerId));
    await trx
      .updateTable('users')
      .set({
        stripe_subscription_id: state.subscriptionId,
        subscription_status: state.status,
        current_period_end: state.currentPeriodEnd,
        cancel_at_period_end: state.cancelAtPeriodEnd,
        pro_until: state.proUntil,
      })
      .where('id', '=', user.id)
      .execute();
    return { outcome: 'synced', userId: user.id, state };
  });
}

/** Event ids are only needed while Stripe may redeliver (3 days); kept 30. */
export const STRIPE_EVENT_RETENTION_DAYS = 30;

export async function pruneStripeEvents(db: Database, now: Date): Promise<number> {
  const cutoff = new Date(now.getTime() - STRIPE_EVENT_RETENTION_DAYS * 24 * 60 * 60_000);
  const r = await db.deleteFrom('stripe_events').where('processed_at', '<', cutoff).executeTakeFirst();
  return Number(r.numDeletedRows);
}

/**
 * Projects within their owner's plan allowance: the oldest MAX_PROJECTS[plan] of each user. The
 * rest are paused (not polled, no manual scans) until the user upgrades or deletes projects.
 * Computed, never stored: an upgrade resumes them with no write.
 */
export function withinAllowance(projectId: Expression<string>, now: Date): Expression<SqlBool> {
  return sql<SqlBool>`${projectId} in (
    select ranked.id from (
      select p2.id,
             row_number() over (partition by p2.user_id order by p2.created_at, p2.id) as n,
             case when u2.pro_until > ${now} then ${MAX_PROJECTS.pro}::int else ${MAX_PROJECTS.free}::int end as allowed
      from projects p2 join users u2 on u2.id = p2.user_id
    ) ranked
    where ranked.n <= ranked.allowed
  )`;
}

/** The user's projects beyond their allowance (paused). */
export async function pausedProjectIds(db: Database, userId: string, now: Date): Promise<string[]> {
  const rows = await db
    .selectFrom('projects as p')
    .innerJoin('users as u', 'u.id', 'p.user_id')
    .select('p.id')
    .select(sql<string>`row_number() over (order by p.created_at, p.id)`.as('n'))
    .select('u.pro_until')
    .where('p.user_id', '=', userId)
    .execute();
  return rows.filter((r) => Number(r.n) > MAX_PROJECTS[planAt(r.pro_until, now)]).map((r) => r.id);
}
