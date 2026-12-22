/**
 * M9 billing (DECISIONS #58).
 * - GET /billing: the caller's plan and project allowance (always registered).
 * - POST /billing/checkout, POST /billing/portal: Stripe-hosted pages (only with Stripe configured).
 * - POST /stripe/webhook: public; the Stripe-Signature over the raw bytes is the authentication,
 *   verified before the body is parsed (CLAUDE.md rule 8). The only writer of subscription state.
 */
import type { FastifyInstance } from 'fastify';
import { BillingCheckoutResponseSchema, BillingPortalResponseSchema, BillingSummarySchema } from '@wafgap/shared';
import { MAX_PROJECTS, planAt } from '../../billing/entitlement.js';
import { HANDLED_EVENTS, verifyStripeEvent, WebhookSignatureError, type BillingClient } from '../../billing/stripe.js';
import type { Database } from '../../db/client.js';
import { applyStripeEvent, ensureStripeCustomer, getUserBilling, pausedProjectIds, stripeEventSeen } from '../../db/billing.js';
import { countProjectsForUser } from '../../db/projects.js';
import type { UsageLimits } from '../../db/usage.js';
import { ConflictError, NotFoundError, RateLimitedError, UnauthorizedError, UpstreamError } from '../../errors.js';
import { perUserLimiter } from './projectWrites.js';

export interface BillingDeps {
  client: BillingClient;
  webhookSecret: string;
  /** False while Pro is closed to new subscribers (DECISIONS #67). Portal, webhook and account deletion still work. */
  checkoutOpen: boolean;
}

export const STRIPE_WEBHOOK_BODY_LIMIT_BYTES = 512 * 1024;
/** Each call creates a Stripe object; a person needs a few. */
export const BILLING_SESSIONS_PER_MINUTE = 10;

const iso = (d: Date | null) => (d ? d.toISOString() : null);

/**
 * Stripe API failures surface as a fixed 502. Only the SDK's error class and code are kept for
 * the log: never Stripe's message, the raw response or the request.
 */
export async function upstream<T>(what: string, f: () => Promise<T>): Promise<T> {
  try {
    return await f();
  } catch (err) {
    if (err instanceof UpstreamError) throw err;
    const e = err as { type?: unknown; code?: unknown };
    const kind = [e.type, e.code].filter((x): x is string => typeof x === 'string' && /^[A-Za-z_]{1,60}$/.test(x)).join('/');
    throw new UpstreamError(`stripe: ${what} failed${kind ? ` (${kind})` : ''}`);
  }
}

export function billingRoutes(app: FastifyInstance, deps: { db: Database; billing: BillingDeps | undefined; limits: UsageLimits; now: () => Date }): void {
  const { db, billing } = deps;

  app.get('/billing', async (req) => {
    const userId = req.auth!.userId;
    const now = deps.now();
    const [b, count, paused] = await Promise.all([getUserBilling(db, userId), countProjectsForUser(db, userId), pausedProjectIds(db, userId, now)]);
    if (!b) throw new NotFoundError('user not found');
    const plan = planAt(b.proUntil, now);
    return BillingSummarySchema.parse({
      plan,
      status: b.status,
      proUntil: plan === 'pro' ? iso(b.proUntil) : null,
      currentPeriodEnd: iso(b.currentPeriodEnd),
      cancelAtPeriodEnd: b.cancelAtPeriodEnd,
      paymentFailed: b.status === 'past_due' || b.status === 'unpaid',
      // Without Stripe there is no portal to send a customer to.
      hasCustomer: billing !== undefined && b.customerId !== null,
      checkoutAvailable: billing?.checkoutOpen ?? false,
      projects: { count, limit: MAX_PROJECTS[plan], paused },
      limits: {
        free: { projects: MAX_PROJECTS.free, analysesPerProjectPerDay: deps.limits.perProjectPerDay },
        pro: { projects: MAX_PROJECTS.pro, analysesPerProjectPerDay: deps.limits.perProjectPerDayPro },
      },
    });
  });

  if (!billing) return;
  const limit = perUserLimiter(BILLING_SESSIONS_PER_MINUTE, 60_000, () => deps.now().getTime());
  const rateLimit = (userId: string) => {
    const wait = limit(userId);
    if (wait !== null) throw new RateLimitedError(`At most ${BILLING_SESSIONS_PER_MINUTE} billing requests per minute.`, wait);
  };

  if (billing.checkoutOpen) app.post('/billing/checkout', async (req) => {
    const userId = req.auth!.userId;
    rateLimit(userId);
    const b = await getUserBilling(db, userId);
    if (!b) throw new NotFoundError('user not found');
    // One subscription per user: an existing one (even one with a failed payment) is managed in the portal.
    if (planAt(b.proUntil, deps.now()) === 'pro' || b.status === 'past_due' || b.status === 'unpaid') {
      throw new ConflictError('You already have a subscription. Manage it from Billing.');
    }
    const customerId = await ensureStripeCustomer(db, userId, () => upstream('customer', () => billing.client.createCustomer(userId)));
    const url = await upstream('checkout', () => billing.client.createCheckoutSession({ customerId, userId }));
    req.log.info({ userId }, 'billing checkout started');
    return BillingCheckoutResponseSchema.parse({ url });
  });

  app.post('/billing/portal', async (req) => {
    const userId = req.auth!.userId;
    rateLimit(userId);
    const b = await getUserBilling(db, userId);
    if (!b?.customerId) throw new NotFoundError('no billing account');
    const url = await upstream('portal', () => billing.client.createPortalSession(b.customerId!));
    return BillingPortalResponseSchema.parse({ url });
  });

  void app.register(async (scope) => {
    scope.removeAllContentTypeParsers();
    scope.addContentTypeParser('*', { parseAs: 'buffer', bodyLimit: STRIPE_WEBHOOK_BODY_LIMIT_BYTES }, (_req, body, done) => done(null, body));

    scope.post('/stripe/webhook', { config: { public: true } }, async (req, reply) => {
      const raw = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
      let event;
      try {
        event = verifyStripeEvent(billing.webhookSecret, raw, req.headers['stripe-signature'], deps.now().getTime());
      } catch (err) {
        if (err instanceof WebhookSignatureError) throw new UnauthorizedError('bad stripe signature');
        throw err;
      }
      // Verified: from here the body is Stripe's.
      const handled = (HANDLED_EVENTS as readonly string[]).includes(event.type);
      // checkout.session.completed for anything but a subscription isn't ours to act on.
      if (!handled || !event.customerId || (event.type === 'checkout.session.completed' && event.mode !== 'subscription')) {
        req.log.info({ eventId: event.id, type: event.type }, 'stripe webhook ignored');
        return reply.code(200).send({ received: true });
      }
      // Cheap duplicate check before calling Stripe; applyStripeEvent re-checks inside its transaction.
      if (await stripeEventSeen(db, event.id)) {
        req.log.info({ eventId: event.id, type: event.type }, 'stripe webhook duplicate');
        return reply.code(200).send({ received: true });
      }
      const customerId = event.customerId;
      // A failure (Stripe or DB) is a 5xx: nothing recorded, Stripe redelivers.
      const r = await applyStripeEvent(db, { id: event.id, type: event.type, created: event.created, customerId }, (c) =>
        upstream('subscriptions', () => billing.client.listSubscriptions(c)),
      );
      if (event.type === 'checkout.session.completed' && r.userId && event.clientReferenceId !== r.userId) {
        // Mapping is by customer id; a mismatch means something else created this session.
        req.log.warn({ eventId: event.id }, 'stripe checkout client_reference_id does not match the customer’s user');
      }
      req.log.info(
        { eventId: event.id, type: event.type, outcome: r.outcome, userId: r.userId, status: r.state?.status ?? null, proUntil: iso(r.state?.proUntil ?? null) },
        'stripe webhook',
      );
      return reply.code(200).send({ received: true });
    });
  });
}
