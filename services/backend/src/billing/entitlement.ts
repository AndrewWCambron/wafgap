/**
 * M9 billing (DECISIONS #58): what a user's Stripe subscriptions entitle them to. Pure: no I/O,
 * no clock except the `now` passed in. The webhook stores `proUntil`; everything else (project
 * limit, paused projects, analysis cap) reads "pro_until > now".
 */

export type Plan = 'free' | 'pro';

/** Projects a user may have, and keep polling, per plan. Pro is the old per-user cap (DECISIONS #35). */
export const MAX_PROJECTS: Record<Plan, number> = { free: 1, pro: 10 };

/** A failed renewal keeps Pro this long from the start of the unpaid period, while Stripe retries. */
export const PAYMENT_GRACE_DAYS = 7;
/** An active subscription's renewal webhook can arrive after the period ends; don't drop to Free meanwhile. */
export const RENEWAL_SLACK_DAYS = 2;

const DAY_MS = 24 * 60 * 60 * 1000;

/** Stripe subscription statuses (the migration's CHECK lists the same). */
export const SUBSCRIPTION_STATUSES = ['incomplete', 'incomplete_expired', 'trialing', 'active', 'past_due', 'canceled', 'unpaid', 'paused'] as const;
export type SubscriptionStatus = (typeof SUBSCRIPTION_STATUSES)[number];

/** The parts of a Stripe subscription that matter here, as read from Stripe (never from a client). */
export interface SubscriptionSnapshot {
  id: string;
  status: SubscriptionStatus;
  currentPeriodStart: Date;
  currentPeriodEnd: Date;
  cancelAtPeriodEnd: boolean;
  /**
   * A scheduled cancellation time. Stripe's Customer Portal cancels "at period end" by setting this
   * to the period end (not cancel_at_period_end), and the API can set any date.
   */
  cancelAt: Date | null;
}

/** When a scheduled cancellation ends access, or null if the subscription isn't set to cancel. */
export function scheduledEnd(s: SubscriptionSnapshot): Date | null {
  if (s.cancelAt) return s.cancelAt;
  return s.cancelAtPeriodEnd ? s.currentPeriodEnd : null;
}

/** What the webhook writes to the user row. All null/false: no subscription worth recording. */
export interface BillingState {
  subscriptionId: string | null;
  status: SubscriptionStatus | null;
  currentPeriodEnd: Date | null;
  cancelAtPeriodEnd: boolean;
  proUntil: Date | null;
}

export const NO_SUBSCRIPTION: BillingState = { subscriptionId: null, status: null, currentPeriodEnd: null, cancelAtPeriodEnd: false, proUntil: null };

/**
 * Until when one subscription grants Pro, from its own dates only (so a late or replayed webhook
 * computes the same answer):
 * - active / trialing: the period end plus a couple of days' slack for the renewal. A scheduled
 *   cancellation (cancel_at, or cancel_at_period_end) keeps access to exactly that time (Stripe then
 *   sends customer.subscription.deleted).
 * - past_due: a renewal payment failed and Stripe is retrying. Grace from the start of the unpaid
 *   period, never past PAYMENT_GRACE_DAYS.
 * - incomplete (first payment not done), incomplete_expired, unpaid (retries exhausted),
 *   canceled, paused: nothing.
 */
export function subscriptionProUntil(s: SubscriptionSnapshot): Date | null {
  switch (s.status) {
    case 'active':
    case 'trialing':
      return scheduledEnd(s) ?? new Date(s.currentPeriodEnd.getTime() + RENEWAL_SLACK_DAYS * DAY_MS);
    case 'past_due':
      return new Date(s.currentPeriodStart.getTime() + PAYMENT_GRACE_DAYS * DAY_MS);
    default:
      return null;
  }
}

/** Ranking when a customer has several: a usable status first, then the latest entitlement, then the latest period. */
const STATUS_RANK: Record<SubscriptionStatus, number> = {
  active: 3,
  trialing: 3,
  past_due: 2,
  unpaid: 1,
  paused: 1,
  incomplete: 1,
  canceled: 0,
  incomplete_expired: 0,
};

/**
 * The user's billing state from ALL of their customer's subscriptions (a double checkout can make
 * two). The subscription that entitles longest wins; with none entitling, the most relevant one is
 * still recorded so the account page can say "payment failed" or "canceled".
 */
export function billingStateFrom(subs: readonly SubscriptionSnapshot[]): BillingState {
  if (subs.length === 0) return NO_SUBSCRIPTION;
  const score = (s: SubscriptionSnapshot) => [subscriptionProUntil(s)?.getTime() ?? -1, STATUS_RANK[s.status], s.currentPeriodEnd.getTime()];
  const best = [...subs].sort((a, b) => {
    const [x, y] = [score(a), score(b)];
    for (let i = 0; i < x.length; i++) if (x[i] !== y[i]) return y[i]! - x[i]!;
    return a.id < b.id ? -1 : 1;
  })[0]!;
  return {
    subscriptionId: best.id,
    status: best.status,
    currentPeriodEnd: best.currentPeriodEnd,
    // Stored as "set to cancel" whichever way Stripe expressed it.
    cancelAtPeriodEnd: scheduledEnd(best) !== null,
    proUntil: subscriptionProUntil(best),
  };
}

export function planAt(proUntil: Date | null, now: Date): Plan {
  return proUntil !== null && proUntil.getTime() > now.getTime() ? 'pro' : 'free';
}
