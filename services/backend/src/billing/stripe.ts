/**
 * The Stripe calls WAFGap makes (M9, DECISIONS #58, #59), behind an interface so tests use a fake.
 * Hosted Checkout with Managed Payments (Stripe, as Link, is the merchant of record: tax, fraud,
 * disputes) and the Customer Portal: no card data ever touches WAFGap. The secret key is a
 * restricted key (Customers write, Checkout Sessions write, Customer portal write, Subscriptions
 * read) and is never logged. The SDK retries 429/5xx with backoff and idempotency keys.
 */
import Stripe from 'stripe';
import { z } from 'zod';
import { SUBSCRIPTION_STATUSES, type SubscriptionSnapshot } from './entitlement.js';

export interface BillingClient {
  /** A new Stripe customer for this user. Idempotent per user for 24 h (Stripe idempotency key). */
  createCustomer(userId: string): Promise<string>;
  /** A hosted Checkout URL for the Pro subscription. */
  createCheckoutSession(input: { customerId: string; userId: string }): Promise<string>;
  /** A hosted Customer Portal URL (cancel, change card, invoices). */
  createPortalSession(customerId: string): Promise<string>;
  /** Every subscription of the customer, any status, read from Stripe. */
  listSubscriptions(customerId: string): Promise<SubscriptionSnapshot[]>;
  /** Deletes the customer, which cancels its subscriptions immediately (account deletion). */
  deleteCustomer(customerId: string): Promise<void>;
}

export interface StripeBillingConfig {
  secretKey: string;
  /** Undefined while Pro is closed to new subscribers: everything but Checkout works. */
  priceId: string | undefined;
  /** The dashboard origin Checkout and the Portal return to. */
  appUrl: string;
}

/** Tags our sessions in the Dashboard (API 2026-03-25.dahlia+): a fixed label + 8 random letters. */
export const CHECKOUT_INTEGRATION_ID = 'wafgap-pro-checkout-qzmhtvkr';

/** Only Stripe's own hosted pages are handed to the browser as redirect targets. */
export function isStripeHostedUrl(url: string, host: 'checkout.stripe.com' | 'billing.stripe.com'): boolean {
  return URL.canParse(url) && new URL(url).protocol === 'https:' && new URL(url).hostname === host;
}

const unix = z.number().int().positive().transform((s) => new Date(s * 1000));
const SubscriptionSchema = z.object({
  id: z.string().regex(/^sub_[A-Za-z0-9]+$/),
  status: z.enum(SUBSCRIPTION_STATUSES),
  cancel_at_period_end: z.boolean(),
  cancel_at: unix.nullable(),
  // Since API 2025-03-31.basil the billing period lives on the items.
  items: z.object({ data: z.array(z.object({ current_period_start: unix, current_period_end: unix })).min(1) }),
});

/** Stripe's subscription → our snapshot. One-price subscriptions: all items share the period. */
export function toSnapshot(raw: unknown): SubscriptionSnapshot {
  const s = SubscriptionSchema.parse(raw);
  const starts = s.items.data.map((i) => i.current_period_start.getTime());
  const ends = s.items.data.map((i) => i.current_period_end.getTime());
  return {
    id: s.id,
    status: s.status,
    cancelAtPeriodEnd: s.cancel_at_period_end,
    cancelAt: s.cancel_at,
    currentPeriodStart: new Date(Math.min(...starts)),
    currentPeriodEnd: new Date(Math.max(...ends)),
  };
}

/**
 * The Pro Checkout Session (DECISIONS #59). Managed Payments: Stripe calculates, collects and remits
 * tax, so automatic_tax, customer_update, adaptive_pricing, payment_method_types and
 * payment_method_configuration must NOT be sent (Stripe rejects them); it collects the name and
 * billing address itself and saves them on the customer.
 */
export function checkoutSessionParams(c: { priceId: string; appUrl: string }, input: { customerId: string; userId: string }): Stripe.Checkout.SessionCreateParams {
  return {
    mode: 'subscription',
    customer: input.customerId,
    client_reference_id: input.userId,
    line_items: [{ price: c.priceId, quantity: 1 }],
    managed_payments: { enabled: true },
    success_url: `${c.appUrl}/account?billing=success`,
    cancel_url: `${c.appUrl}/account?billing=canceled`,
    integration_identifier: CHECKOUT_INTEGRATION_ID,
  };
}

export class BillingUpstreamError extends Error {
  override readonly name = 'BillingUpstreamError';
}

export function createStripeBilling(c: StripeBillingConfig): BillingClient {
  // Bounded so a request (checkout: two calls; webhook: one, inside a DB transaction) finishes well
  // inside the API Lambda's 15 s timeout. The SDK retries 429/5xx with backoff + idempotency keys.
  const stripe = new Stripe(c.secretKey, { maxNetworkRetries: 1, timeout: 3_000 });
  const url = (u: string | null | undefined, host: 'checkout.stripe.com' | 'billing.stripe.com') => {
    if (!u || !isStripeHostedUrl(u, host)) throw new BillingUpstreamError(`stripe: unexpected ${host} url`);
    return u;
  };
  return {
    async createCustomer(userId) {
      // Metadata is a fallback pointer only; webhooks map customers to users by id (users.stripe_customer_id).
      const customer = await stripe.customers.create({ metadata: { wafgap_user_id: userId } }, { idempotencyKey: `wafgap-customer-${userId}` });
      return customer.id;
    },
    async createCheckoutSession({ customerId, userId }) {
      if (!c.priceId) throw new BillingUpstreamError('stripe: checkout is closed');
      const session = await stripe.checkout.sessions.create(checkoutSessionParams({ priceId: c.priceId, appUrl: c.appUrl }, { customerId, userId }));
      return url(session.url, 'checkout.stripe.com');
    },
    async createPortalSession(customerId) {
      const session = await stripe.billingPortal.sessions.create({ customer: customerId, return_url: `${c.appUrl}/account` });
      return url(session.url, 'billing.stripe.com');
    },
    async listSubscriptions(customerId) {
      const out: SubscriptionSnapshot[] = [];
      // status 'all' includes canceled ones; a customer has a handful at most.
      for await (const s of stripe.subscriptions.list({ customer: customerId, status: 'all', limit: 100 })) {
        out.push(toSnapshot(s));
        if (out.length >= 100) break;
      }
      return out;
    },
    async deleteCustomer(customerId) {
      try {
        await stripe.customers.del(customerId);
      } catch (err) {
        // Already gone counts as done (a retried account deletion).
        if (err instanceof Stripe.errors.StripeInvalidRequestError && err.code === 'resource_missing') return;
        throw err;
      }
    },
  };
}

/** The webhook events that change entitlement. Everything else is acknowledged and ignored. */
export const HANDLED_EVENTS = ['checkout.session.completed', 'customer.subscription.updated', 'customer.subscription.deleted', 'invoice.payment_failed'] as const;
export type HandledEventType = (typeof HANDLED_EVENTS)[number];

export interface VerifiedEvent {
  id: string;
  type: string;
  created: Date;
  /** The Stripe customer the event is about (all handled events carry one), or null. */
  customerId: string | null;
  /** checkout.session.completed only: our user id from client_reference_id, for a consistency check. */
  clientReferenceId: string | null;
  /** checkout.session.completed only: 'subscription' for ours. */
  mode: string | null;
}

export class WebhookSignatureError extends Error {
  override readonly name = 'WebhookSignatureError';
}

const idOf = z.union([z.string(), z.object({ id: z.string() }).transform((o) => o.id)]);
const EventSchema = z.object({
  id: z.string().regex(/^evt_[A-Za-z0-9]{1,250}$/),
  type: z.string().max(100),
  created: z.number().int().positive(),
  data: z.object({
    object: z.looseObject({
      // Lenient: a verified event of a type we don't handle must still be acknowledged (a 5xx
      // would make Stripe retry it for days). Unexpected shapes read as absent.
      customer: idOf.nullish().catch(null),
      client_reference_id: z.string().max(200).nullish().catch(null),
      mode: z.string().max(50).nullish().catch(null),
    }),
  }),
});

/**
 * Verifies the Stripe-Signature header over the raw bytes (HMAC-SHA256, constant-time compare,
 * timestamp within 5 minutes: the SDK's verifier), and only then parses. Throws
 * WebhookSignatureError on any signature problem; the error never echoes the header or body.
 */
export function verifyStripeEvent(secret: string, raw: Buffer, header: string | string[] | undefined, nowMs?: number): VerifiedEvent {
  if (typeof header !== 'string' || header.length === 0 || header.length > 2048) throw new WebhookSignatureError('missing signature');
  let event: unknown;
  try {
    event = Stripe.webhooks.constructEvent(raw, header, secret, 300, undefined, nowMs);
  } catch {
    throw new WebhookSignatureError('bad signature');
  }
  // Verified: from here the body is Stripe's. Still validated before use.
  const e = EventSchema.parse(event);
  const customer = e.data.object.customer ?? null;
  return {
    id: e.id,
    type: e.type,
    created: new Date(e.created * 1000),
    customerId: customer && /^cus_[A-Za-z0-9]{1,250}$/.test(customer) ? customer : null,
    clientReferenceId: e.data.object.client_reference_id ?? null,
    mode: e.data.object.mode ?? null,
  };
}
