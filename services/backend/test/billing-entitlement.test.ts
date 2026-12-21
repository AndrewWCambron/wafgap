import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  billingStateFrom,
  NO_SUBSCRIPTION,
  PAYMENT_GRACE_DAYS,
  planAt,
  RENEWAL_SLACK_DAYS,
  subscriptionProUntil,
  type SubscriptionSnapshot,
} from '../src/billing/entitlement.js';
import { checkoutSessionParams, isStripeHostedUrl, toSnapshot } from '../src/billing/stripe.js';

const DAY = 86_400_000;
const START = new Date('2027-01-01T00:00:00Z');
const END = new Date('2027-02-01T00:00:00Z');
const sub = (over: Partial<SubscriptionSnapshot> = {}): SubscriptionSnapshot => ({
  id: 'sub_A',
  status: 'active',
  currentPeriodStart: START,
  currentPeriodEnd: END,
  cancelAtPeriodEnd: false,
  cancelAt: null,
  ...over,
});

test('active / trialing: Pro to the period end plus renewal slack', () => {
  for (const status of ['active', 'trialing'] as const) {
    assert.deepEqual(subscriptionProUntil(sub({ status })), new Date(END.getTime() + RENEWAL_SLACK_DAYS * DAY));
  }
});

test('cancellation keeps access until exactly the period end, then nothing', () => {
  const until = subscriptionProUntil(sub({ cancelAtPeriodEnd: true }))!;
  assert.deepEqual(until, END);
  assert.equal(planAt(until, new Date(END.getTime() - 1)), 'pro');
  assert.equal(planAt(until, END), 'free');
  assert.equal(subscriptionProUntil(sub({ status: 'canceled' })), null);
});

test('the Customer Portal\'s cancellation (cancel_at = period end) ends Pro exactly then and counts as cancelling', () => {
  const s = sub({ cancelAt: END });
  assert.deepEqual(subscriptionProUntil(s), END);
  assert.equal(billingStateFrom([s]).cancelAtPeriodEnd, true);
  // A custom earlier cancel date wins over the period end.
  const early = new Date(END.getTime() - 10 * DAY);
  assert.deepEqual(subscriptionProUntil(sub({ cancelAt: early })), early);
});

test('past_due: grace from the start of the unpaid period, whatever time the webhook arrives', () => {
  const until = subscriptionProUntil(sub({ status: 'past_due' }))!;
  assert.deepEqual(until, new Date(START.getTime() + PAYMENT_GRACE_DAYS * DAY));
  assert.equal(planAt(until, new Date(START.getTime() + 6 * DAY)), 'pro');
  assert.equal(planAt(until, new Date(START.getTime() + 7 * DAY)), 'free');
});

test('no Pro for incomplete, incomplete_expired, unpaid, paused, canceled', () => {
  for (const status of ['incomplete', 'incomplete_expired', 'unpaid', 'paused', 'canceled'] as const) {
    assert.equal(subscriptionProUntil(sub({ status })), null, status);
  }
});

test('billingStateFrom: none → free; several → the one that entitles longest; else the most relevant', () => {
  assert.deepEqual(billingStateFrom([]), NO_SUBSCRIPTION);
  const canceled = sub({ id: 'sub_old', status: 'canceled', currentPeriodEnd: new Date(END.getTime() + 90 * DAY) });
  const active = sub({ id: 'sub_new' });
  const s = billingStateFrom([canceled, active]);
  assert.equal(s.subscriptionId, 'sub_new');
  assert.equal(s.status, 'active');
  // Order of input doesn't matter.
  assert.deepEqual(billingStateFrom([active, canceled]), s);
  // Nothing entitles: the unpaid one is shown over the canceled one (the account page can say why).
  const unpaid = sub({ id: 'sub_unpaid', status: 'unpaid' });
  const none = billingStateFrom([canceled, unpaid]);
  assert.equal(none.status, 'unpaid');
  assert.equal(none.proUntil, null);
});

test('toSnapshot: reads the billing period from the items (API basil+) and rejects unknown statuses', () => {
  const raw = {
    id: 'sub_1Abc',
    status: 'active',
    cancel_at_period_end: true,
    cancel_at: null,
    items: { data: [{ current_period_start: START.getTime() / 1000, current_period_end: END.getTime() / 1000 }] },
    customer: 'cus_X',
  };
  assert.deepEqual(toSnapshot(raw), { id: 'sub_1Abc', status: 'active', cancelAtPeriodEnd: true, cancelAt: null, currentPeriodStart: START, currentPeriodEnd: END });
  assert.deepEqual(toSnapshot({ ...raw, cancel_at_period_end: false, cancel_at: END.getTime() / 1000 }).cancelAt, END);
  assert.throws(() => toSnapshot({ ...raw, status: 'weird' }));
  assert.throws(() => toSnapshot({ ...raw, items: { data: [] } }));
});

test('SECURITY: only Stripe-hosted https URLs are redirect targets', () => {
  assert.ok(isStripeHostedUrl('https://checkout.stripe.com/c/pay/cs_test_1', 'checkout.stripe.com'));
  assert.ok(isStripeHostedUrl('https://billing.stripe.com/p/session/x', 'billing.stripe.com'));
  for (const u of ['http://checkout.stripe.com/x', 'https://checkout.stripe.com.evil.com/x', 'https://evil.com/?checkout.stripe.com', 'javascript:alert(1)', 'https://billing.stripe.com/x']) {
    assert.equal(isStripeHostedUrl(u, 'checkout.stripe.com'), false, u);
  }
});

test('Checkout uses Managed Payments and none of the parameters it forbids', () => {
  const p = checkoutSessionParams({ priceId: 'price_1Abc', appUrl: 'https://app.wafgap.com' }, { customerId: 'cus_X', userId: 'u-1' });
  assert.deepEqual(p.managed_payments, { enabled: true });
  assert.equal(p.mode, 'subscription');
  assert.equal(p.customer, 'cus_X');
  assert.equal(p.client_reference_id, 'u-1');
  assert.deepEqual(p.line_items, [{ price: 'price_1Abc', quantity: 1 }]);
  assert.equal(p.success_url, 'https://app.wafgap.com/account?billing=success');
  for (const k of ['automatic_tax', 'customer_update', 'adaptive_pricing', 'payment_method_types', 'payment_method_configuration', 'tax_id_collection', 'invoice_creation']) {
    assert.equal(k in p, false, `${k} is not allowed with Managed Payments`);
  }
});
