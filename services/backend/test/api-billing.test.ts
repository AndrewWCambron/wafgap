/**
 * M9 billing (DECISIONS #58): Stripe webhook security and idempotency, checkout/portal, plan
 * effects (paused projects) and account deletion. Real signatures (the SDK's test header), a fake
 * Stripe API. Needs the local Supabase DB (`pnpm db:start`).
 */
import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import Stripe from 'stripe';
import { BillingSummarySchema } from '@wafgap/shared';
import { createDb } from '../src/db/client.js';
import { listDueProjects } from '../src/db/maintenance.js';
import type { SubscriptionSnapshot } from '../src/billing/entitlement.js';
import type { BillingClient } from '../src/billing/stripe.js';
import { seedProject, seedUser, testApp, type SeededUser } from './helpers/api.js';

const { db, destroy } = createDb('postgresql://postgres:postgres@127.0.0.1:54322/postgres');
const users: string[] = [];
const events: string[] = [];
const apps: Array<ReturnType<typeof testApp>> = [];
const SECRET = `whsec_${randomBytes(24).toString('base64url').replace(/[-_]/g, 'a')}`;
const DAY = 86_400_000;

after(async () => {
  for (const a of apps) await a.close();
  if (users.length) await db.deleteFrom('users').where('id', 'in', users).execute();
  if (events.length) await db.deleteFrom('stripe_events').where('id', 'in', events).execute();
  await destroy();
});

/** A fake Stripe API: subscriptions per customer, as Stripe would return them right now. */
function fakeStripe() {
  const subs = new Map<string, SubscriptionSnapshot[]>();
  const calls = { list: 0, createCustomer: 0, checkout: [] as string[], portal: [] as string[], deleted: [] as string[] };
  const fail = { list: false, delete: false };
  const client: BillingClient = {
    async createCustomer(userId) {
      calls.createCustomer++;
      await new Promise((r) => setTimeout(r, 20)); // widen the race window
      return `cus_${userId.replace(/-/g, '')}`;
    },
    async createCheckoutSession({ customerId }) {
      calls.checkout.push(customerId);
      return `https://checkout.stripe.com/c/pay/cs_test_${customerId}`;
    },
    async createPortalSession(customerId) {
      calls.portal.push(customerId);
      return `https://billing.stripe.com/p/session/test_${customerId}`;
    },
    async listSubscriptions(customerId) {
      calls.list++;
      await new Promise((r) => setTimeout(r, 10));
      if (fail.list) throw Object.assign(new Error('Stripe says: sk_test_SHOULDNOTLEAK'), { type: 'StripeAPIError' });
      return subs.get(customerId) ?? [];
    },
    async deleteCustomer(customerId) {
      if (fail.delete) throw Object.assign(new Error('boom'), { type: 'StripeConnectionError' });
      calls.deleted.push(customerId);
    },
  };
  return { client, subs, calls, fail };
}

function setup(opts: { now?: () => Date; checkoutOpen?: boolean } = {}) {
  const stripe = fakeStripe();
  const app = testApp(db, { billing: { client: stripe.client, webhookSecret: SECRET, checkoutOpen: opts.checkoutOpen ?? true }, ...(opts.now ? { now: opts.now } : {}) });
  apps.push(app);
  return { app, ...stripe };
}

async function customerUser(): Promise<SeededUser & { customerId: string }> {
  const u = await seedUser(db, users);
  const customerId = `cus_${u.userId.replace(/-/g, '')}`;
  await db.updateTable('users').set({ stripe_customer_id: customerId }).where('id', '=', u.userId).execute();
  return { ...u, customerId };
}

const now = () => new Date();
const period = (status: SubscriptionSnapshot['status'], over: Partial<SubscriptionSnapshot> = {}): SubscriptionSnapshot => ({
  id: `sub_${randomUUID().replace(/-/g, '').slice(0, 14)}`,
  status,
  currentPeriodStart: new Date(Date.now() - DAY),
  currentPeriodEnd: new Date(Date.now() + 29 * DAY),
  cancelAtPeriodEnd: false,
  cancelAt: null,
  ...over,
});

function stripeEvent(type: string, object: Record<string, unknown>, id = `evt_${randomUUID().replace(/-/g, '')}`) {
  events.push(id);
  return JSON.stringify({ id, object: 'event', api_version: '2026-12-16.endive', type, created: Math.floor(Date.now() / 1000), livemode: false, data: { object } });
}
const sigFor = (payload: string, opts: { secret?: string; timestamp?: number } = {}) =>
  Stripe.webhooks.generateTestHeaderString({ payload, secret: opts.secret ?? SECRET, ...(opts.timestamp ? { timestamp: opts.timestamp } : {}) });
const deliver = (app: ReturnType<typeof testApp>, payload: string, headers: Record<string, string> = { 'stripe-signature': sigFor(payload) }) =>
  app.inject({ method: 'POST', url: '/stripe/webhook', payload, headers: { 'content-type': 'application/json; charset=utf-8', ...headers } });

const billingRow = (userId: string) =>
  db.selectFrom('users').select(['stripe_subscription_id', 'subscription_status', 'pro_until', 'cancel_at_period_end', 'current_period_end']).where('id', '=', userId).executeTakeFirstOrThrow();
const eventRows = (id: string) => db.selectFrom('stripe_events').select('id').where('id', '=', id).execute();
const summary = async (app: ReturnType<typeof testApp>, u: SeededUser) => BillingSummarySchema.parse((await app.inject({ method: 'GET', url: '/billing', headers: u.headers })).json());
const eventId = (payload: string) => (JSON.parse(payload) as { id: string }).id;

test('Pro closed to new subscribers: no checkout, but portal, webhook and account deletion still work', async () => {
  const { app, subs, calls } = setup({ checkoutOpen: false });
  const u = await customerUser();
  assert.equal((await summary(app, u)).checkoutAvailable, false);
  assert.equal((await app.inject({ method: 'POST', url: '/billing/checkout', headers: u.headers })).statusCode, 404);
  assert.equal(calls.checkout.length + calls.createCustomer, 0);

  assert.equal((await app.inject({ method: 'POST', url: '/billing/portal', headers: u.headers })).statusCode, 200);
  subs.set(u.customerId, [period('active')]);
  assert.equal((await deliver(app, stripeEvent('customer.subscription.updated', { object: 'subscription', id: 'sub_x', customer: u.customerId }))).statusCode, 200);
  assert.equal((await summary(app, u)).plan, 'pro', 'an existing subscriber keeps what they paid for');
  assert.ok((await app.inject({ method: 'DELETE', url: '/me', headers: u.headers })).statusCode < 300);
  assert.deepEqual(calls.deleted, [u.customerId]);
});

// --- webhook security ----------------------------------------------------------------------------

test('SECURITY: missing, wrong, tampered or stale signatures are 401, call nothing and change nothing', async () => {
  const { app, calls, subs } = setup();
  const u = await customerUser();
  subs.set(u.customerId, [period('active')]);
  const body = stripeEvent('customer.subscription.updated', { object: 'subscription', id: 'sub_x', customer: u.customerId });
  const cases: Array<[string, Record<string, string>]> = [
    [body, {}],
    [body, { 'stripe-signature': '' }],
    [body, { 'stripe-signature': sigFor(body, { secret: 'whsec_wrongwrongwrongwrongwrong' }) }],
    [body.replace('subscription.updated', 'subscription.deleted'), { 'stripe-signature': sigFor(body) }],
    [body, { 'stripe-signature': sigFor(body, { timestamp: Math.floor(Date.now() / 1000) - 600 }) }],
    [body, { 'stripe-signature': sigFor(body).replace(/v1=[0-9a-f]+/, `v1=${'0'.repeat(64)}`) }],
    [body, { 'stripe-signature': 'garbage' }],
    ['{not json', { 'stripe-signature': sigFor(body) }],
  ];
  for (const [payload, headers] of cases) {
    const res = await deliver(app, payload, headers);
    assert.equal(res.statusCode, 401, JSON.stringify(headers));
    assert.deepEqual(res.json(), { error: { code: 'unauthorized', message: 'Authentication required.' } });
  }
  assert.equal(calls.list, 0, 'Stripe is never called for an unverified event');
  assert.equal((await eventRows(eventId(body))).length, 0);
  assert.equal((await billingRow(u.userId)).pro_until, null);
});

test('SECURITY: the signature is over the raw bytes; re-serialized JSON does not verify', async () => {
  const { app, subs } = setup();
  const u = await customerUser();
  subs.set(u.customerId, [period('active')]);
  const id = `evt_${randomUUID().replace(/-/g, '')}`;
  events.push(id);
  const raw = `{ "id": "${id}", "object": "event", "type": "customer.subscription.updated", "created": ${Math.floor(Date.now() / 1000)},\n "data": {"object": {"object": "subscription", "customer": "${u.customerId}"}} }`;
  assert.equal((await deliver(app, raw, { 'stripe-signature': sigFor(JSON.stringify(JSON.parse(raw))) })).statusCode, 401);
  assert.equal((await deliver(app, raw)).statusCode, 200);
  assert.ok((await billingRow(u.userId)).pro_until);
});

test('SECURITY: GET /billing needs a session; checkout and portal act only on the caller', async () => {
  const { app, subs, calls } = setup();
  assert.equal((await app.inject({ method: 'GET', url: '/billing' })).statusCode, 401);
  assert.equal((await app.inject({ method: 'POST', url: '/billing/checkout' })).statusCode, 401);
  assert.equal((await app.inject({ method: 'POST', url: '/billing/portal' })).statusCode, 401);

  // Two users: Alice is Pro with a customer; Bob sees none of it and can't reach her customer.
  const alice = await customerUser();
  await seedProject(db, alice.userId);
  subs.set(alice.customerId, [period('active')]);
  await deliver(app, stripeEvent('customer.subscription.updated', { object: 'subscription', customer: alice.customerId }));
  const bob = await seedUser(db, users);
  const b = await summary(app, bob);
  assert.equal(b.plan, 'free');
  assert.equal(b.hasCustomer, false);
  assert.equal(b.projects.count, 0, "Alice's project isn't counted for Bob");
  assert.equal((await app.inject({ method: 'POST', url: '/billing/portal', headers: bob.headers })).statusCode, 404);
  assert.deepEqual(calls.portal, [], "no portal session for Alice's customer");
  const checkout = await app.inject({ method: 'POST', url: '/billing/checkout', headers: bob.headers });
  assert.equal(checkout.statusCode, 200);
  assert.ok(!calls.checkout.includes(alice.customerId), 'Bob gets his own customer');
  assert.equal((await summary(app, alice)).plan, 'pro');
});

test('a verified event with an unexpected shape is acknowledged, not retried forever', async () => {
  const { app, calls } = setup();
  const body = stripeEvent('billing_portal.configuration.updated', { object: 'billing_portal.configuration', customer: 42, mode: { x: 1 } });
  assert.equal((await deliver(app, body)).statusCode, 200);
  assert.equal(calls.list, 0);
});

// --- webhook → state -----------------------------------------------------------------------------

test('checkout.session.completed: the user becomes Pro from Stripe state, mapped by customer id', async () => {
  const { app, subs } = setup();
  const u = await customerUser();
  const s = period('active');
  subs.set(u.customerId, [s]);
  const body = stripeEvent('checkout.session.completed', { object: 'checkout.session', mode: 'subscription', customer: u.customerId, client_reference_id: u.userId, subscription: s.id });
  assert.equal((await deliver(app, body)).statusCode, 200);
  const row = await billingRow(u.userId);
  assert.equal(row.stripe_subscription_id, s.id);
  assert.equal(row.subscription_status, 'active');
  assert.ok(row.pro_until! > s.currentPeriodEnd, 'renewal slack');
  const sum = await summary(app, u);
  assert.equal(sum.plan, 'pro');
  assert.deepEqual(sum.projects, { count: 0, limit: 10, paused: [] });
});

test('IDEMPOTENCY: the same event delivered twice is processed once', async () => {
  const { app, subs, calls } = setup();
  const u = await customerUser();
  subs.set(u.customerId, [period('active')]);
  const body = stripeEvent('customer.subscription.updated', { object: 'subscription', customer: u.customerId });
  assert.equal((await deliver(app, body)).statusCode, 200);
  const first = await billingRow(u.userId);
  // Stripe's state changes, but a redelivery of the SAME event must not re-process.
  subs.set(u.customerId, [period('canceled')]);
  assert.equal((await deliver(app, body)).statusCode, 200);
  assert.equal(calls.list, 1, 'Stripe read once');
  assert.deepEqual(await billingRow(u.userId), first);
  assert.equal((await eventRows(eventId(body))).length, 1);
});

test('IDEMPOTENCY: concurrent deliveries of one event: one sync, one row, all 200', async () => {
  const { app, subs, calls } = setup();
  const u = await customerUser();
  subs.set(u.customerId, [period('active')]);
  const body = stripeEvent('customer.subscription.updated', { object: 'subscription', customer: u.customerId });
  const results = await Promise.all(Array.from({ length: 6 }, () => deliver(app, body)));
  assert.ok(results.every((r) => r.statusCode === 200));
  assert.equal(calls.list, 1, 'the row lock + event insert let exactly one delivery sync');
  assert.equal((await eventRows(eventId(body))).length, 1);
  assert.equal((await billingRow(u.userId)).subscription_status, 'active');
});

test('ORDERING: events out of order still leave Stripe’s current state', async () => {
  const { app, subs } = setup();
  const u = await customerUser();
  const s = period('canceled');
  subs.set(u.customerId, [s]); // Stripe now: canceled
  const deleted = stripeEvent('customer.subscription.deleted', { object: 'subscription', id: s.id, customer: u.customerId });
  const olderUpdate = stripeEvent('customer.subscription.updated', { object: 'subscription', id: s.id, customer: u.customerId, status: 'active' });
  assert.equal((await deliver(app, deleted)).statusCode, 200);
  assert.equal((await deliver(app, olderUpdate)).statusCode, 200, 'a stale "active" payload arriving late');
  const row = await billingRow(u.userId);
  assert.equal(row.subscription_status, 'canceled');
  assert.equal(row.pro_until, null);
});

test('cancellation keeps Pro until the period ends; customer.subscription.deleted ends it', async () => {
  const { app, subs } = setup();
  const u = await customerUser();
  const s = period('active', { cancelAtPeriodEnd: true });
  subs.set(u.customerId, [s]);
  await deliver(app, stripeEvent('customer.subscription.updated', { object: 'subscription', customer: u.customerId }));
  let sum = await summary(app, u);
  assert.equal(sum.plan, 'pro');
  assert.equal(sum.cancelAtPeriodEnd, true);
  assert.equal(sum.proUntil, s.currentPeriodEnd.toISOString(), 'exactly the period end, no slack');

  subs.set(u.customerId, [{ ...s, status: 'canceled' }]);
  await deliver(app, stripeEvent('customer.subscription.deleted', { object: 'subscription', customer: u.customerId }));
  sum = await summary(app, u);
  assert.equal(sum.plan, 'free');
  assert.equal(sum.status, 'canceled');
});

test('portal cancellation (cancel_at = period end): Pro until exactly then, shown as cancelling', async () => {
  const { app, subs } = setup();
  const u = await customerUser();
  const s = period('active');
  subs.set(u.customerId, [{ ...s, cancelAt: s.currentPeriodEnd }]);
  await deliver(app, stripeEvent('customer.subscription.updated', { object: 'subscription', customer: u.customerId }));
  const sum = await summary(app, u);
  assert.equal(sum.plan, 'pro');
  assert.equal(sum.cancelAtPeriodEnd, true);
  assert.equal(sum.proUntil, s.currentPeriodEnd.toISOString());
});

test('invoice.payment_failed: Pro continues through the grace period, then Free', async () => {
  const u = await customerUser();
  const start = new Date(Date.now() - 2 * DAY); // the unpaid period started 2 days ago
  let clock = new Date();
  const { app, subs } = setup({ now: () => clock });
  subs.set(u.customerId, [period('past_due', { currentPeriodStart: start, currentPeriodEnd: new Date(start.getTime() + 30 * DAY) })]);
  await deliver(app, stripeEvent('invoice.payment_failed', { object: 'invoice', customer: u.customerId, parent: { type: 'subscription_details' } }));
  let sum = await summary(app, u);
  assert.equal(sum.plan, 'pro');
  assert.equal(sum.paymentFailed, true);
  assert.equal(sum.proUntil, new Date(start.getTime() + 7 * DAY).toISOString());
  clock = new Date(start.getTime() + 7 * DAY + 1000); // grace over, Stripe still retrying
  sum = await summary(app, u);
  assert.equal(sum.plan, 'free');
  assert.equal(sum.paymentFailed, true);
  assert.equal(sum.projects.limit, 1);
});

test('a later payment recovery restores Pro (the next event re-reads Stripe)', async () => {
  const { app, subs } = setup();
  const u = await customerUser();
  subs.set(u.customerId, [period('unpaid')]);
  await deliver(app, stripeEvent('invoice.payment_failed', { object: 'invoice', customer: u.customerId }));
  assert.equal((await summary(app, u)).plan, 'free', 'unpaid: Stripe gave up retrying');
  subs.set(u.customerId, [period('active')]);
  await deliver(app, stripeEvent('customer.subscription.updated', { object: 'subscription', customer: u.customerId }));
  assert.equal((await summary(app, u)).plan, 'pro');
});

test('ignored: unhandled event types and non-subscription checkouts are 200, unrecorded, no Stripe call', async () => {
  const { app, calls } = setup();
  const u = await customerUser();
  for (const body of [
    stripeEvent('customer.created', { object: 'customer', id: u.customerId }),
    stripeEvent('invoice.paid', { object: 'invoice', customer: u.customerId }),
    stripeEvent('checkout.session.completed', { object: 'checkout.session', mode: 'payment', customer: u.customerId }),
    stripeEvent('customer.subscription.updated', { object: 'subscription', customer: null }),
  ]) {
    assert.equal((await deliver(app, body)).statusCode, 200);
    assert.equal((await eventRows(eventId(body))).length, 0);
  }
  assert.equal(calls.list, 0);
});

test('an unknown customer is acknowledged and recorded; no user changes', async () => {
  const { app, calls } = setup();
  const body = stripeEvent('customer.subscription.updated', { object: 'subscription', customer: 'cus_NotOneOfOurs123' });
  assert.equal((await deliver(app, body)).statusCode, 200);
  assert.equal((await eventRows(eventId(body))).length, 1);
  assert.equal(calls.list, 0);
});

test('RETRY: a Stripe failure is a 502 with no detail, nothing recorded; the redelivery syncs', async () => {
  const logs: string[] = [];
  const stripe = fakeStripe();
  const app = testApp(db, { billing: { client: stripe.client, webhookSecret: SECRET, checkoutOpen: true }, logger: { level: 'info', stream: { write: (m: string) => logs.push(m) } } });
  apps.push(app);
  const u = await customerUser();
  stripe.subs.set(u.customerId, [period('active')]);
  const body = stripeEvent('customer.subscription.updated', { object: 'subscription', customer: u.customerId });
  stripe.fail.list = true;
  const res = await deliver(app, body);
  assert.equal(res.statusCode, 502);
  assert.deepEqual(res.json(), { error: { code: 'upstream_error', message: 'An upstream service failed. Try again later.' } });
  assert.equal((await eventRows(eventId(body))).length, 0, 'rolled back, so Stripe redelivers');
  assert.equal((await billingRow(u.userId)).pro_until, null);
  assert.ok(!logs.join('\n').includes('SHOULDNOTLEAK'), 'Stripe error text is not logged');
  stripe.fail.list = false;
  assert.equal((await deliver(app, body)).statusCode, 200);
  assert.ok((await billingRow(u.userId)).pro_until);
});

// --- checkout and portal -------------------------------------------------------------------------

test('checkout: one customer per user even under concurrency; returns a Stripe Checkout URL', async () => {
  const { app, calls } = setup();
  const u = await seedUser(db, users);
  const results = await Promise.all(Array.from({ length: 4 }, () => app.inject({ method: 'POST', url: '/billing/checkout', headers: u.headers })));
  assert.ok(results.every((r) => r.statusCode === 200));
  assert.equal(calls.createCustomer, 1);
  const customer = (await db.selectFrom('users').select('stripe_customer_id').where('id', '=', u.userId).executeTakeFirstOrThrow()).stripe_customer_id;
  assert.equal(customer, `cus_${u.userId.replace(/-/g, '')}`);
  assert.ok(results.every((r) => r.json().url.startsWith('https://checkout.stripe.com/')));
  assert.ok(calls.checkout.every((c) => c === customer));
  // The plan comes only from the webhook: starting a checkout changes nothing.
  assert.equal((await summary(app, u)).plan, 'free');
});

test('checkout: refused (409) while subscribed or with a failed payment; portal needs a customer', async () => {
  const { app, subs } = setup();
  const fresh = await seedUser(db, users);
  assert.equal((await app.inject({ method: 'POST', url: '/billing/portal', headers: fresh.headers })).statusCode, 404);

  const u = await customerUser();
  subs.set(u.customerId, [period('active')]);
  await deliver(app, stripeEvent('customer.subscription.updated', { object: 'subscription', customer: u.customerId }));
  const again = await app.inject({ method: 'POST', url: '/billing/checkout', headers: u.headers });
  assert.equal(again.statusCode, 409);
  const portal = await app.inject({ method: 'POST', url: '/billing/portal', headers: u.headers });
  assert.equal(portal.statusCode, 200);
  assert.ok(portal.json().url.startsWith('https://billing.stripe.com/'));

  subs.set(u.customerId, [period('past_due', { currentPeriodStart: new Date(Date.now() - 30 * DAY) })]);
  await deliver(app, stripeEvent('invoice.payment_failed', { object: 'invoice', customer: u.customerId }));
  assert.equal((await summary(app, u)).plan, 'free', 'grace over');
  assert.equal((await app.inject({ method: 'POST', url: '/billing/checkout', headers: u.headers })).statusCode, 409, 'fix the card in the portal instead');
});

test('without Stripe configured: GET /billing works (Free, checkout unavailable); the rest is not registered', async () => {
  const app = testApp(db);
  apps.push(app);
  const u = await seedUser(db, users);
  const sum = await summary(app, u);
  assert.equal(sum.plan, 'free');
  assert.equal(sum.checkoutAvailable, false);
  assert.equal((await app.inject({ method: 'POST', url: '/billing/checkout', headers: u.headers })).statusCode, 404);
  // Not registered: even with a session it's a 404 (without one, the auth hook answers 401 first).
  assert.equal((await app.inject({ method: 'POST', url: '/stripe/webhook', payload: '{}', headers: { 'content-type': 'application/json', ...u.headers } })).statusCode, 404);
});

// --- plan effects --------------------------------------------------------------------------------

test('downgrade: projects beyond the Free allowance are paused (not polled, no manual scans); upgrade resumes', async () => {
  const { app, subs } = setup();
  const u = await customerUser();
  const first = await seedProject(db, u.userId);
  const second = await seedProject(db, u.userId);
  const third = await seedProject(db, u.userId);
  const due = async () => new Set(await listDueProjects(db, now(), 100_000));

  let sum = await summary(app, u);
  assert.deepEqual(sum.projects.paused.sort(), [second, third].sort());
  let d = await due();
  assert.ok(d.has(first) && !d.has(second) && !d.has(third), 'only the oldest project polls on Free');

  subs.set(u.customerId, [period('active')]);
  await deliver(app, stripeEvent('customer.subscription.updated', { object: 'subscription', customer: u.customerId }));
  sum = await summary(app, u);
  assert.deepEqual(sum.projects, { count: 3, limit: 10, paused: [] });
  d = await due();
  assert.ok(d.has(first) && d.has(second) && d.has(third), 'all resume with no write to projects');
});

// --- account deletion ----------------------------------------------------------------------------

test('DELETE /me deletes the Stripe customer first; if Stripe fails, the account stays (502)', async () => {
  const { app, calls, fail } = setup();
  const u = await customerUser();
  fail.delete = true;
  assert.equal((await app.inject({ method: 'DELETE', url: '/me', headers: u.headers })).statusCode, 502);
  assert.equal((await db.selectFrom('users').select('id').where('id', '=', u.userId).execute()).length, 1, 'never delete an account that may still be billed');
  fail.delete = false;
  assert.equal((await app.inject({ method: 'DELETE', url: '/me', headers: u.headers })).statusCode, 204);
  assert.deepEqual(calls.deleted, [u.customerId]);
  assert.equal((await db.selectFrom('users').select('id').where('id', '=', u.userId).execute()).length, 0);
});

test('DELETE /me with a Stripe customer but billing not configured refuses rather than orphaning it', async () => {
  const app = testApp(db);
  apps.push(app);
  const u = await customerUser();
  assert.equal((await app.inject({ method: 'DELETE', url: '/me', headers: u.headers })).statusCode, 502);
  assert.equal((await db.selectFrom('users').select('id').where('id', '=', u.userId).execute()).length, 1);
});
