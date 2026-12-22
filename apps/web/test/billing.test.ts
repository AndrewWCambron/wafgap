import { test } from "node:test";
import assert from "node:assert/strict";
import { BillingCheckoutResponseSchema, BillingPortalResponseSchema, BillingSummarySchema, type BillingSummary } from "@wafgap/shared";
import { billingActions, billingStatusLine, showPlans } from "../lib/billing";

const base: BillingSummary = BillingSummarySchema.parse({
  plan: "free",
  status: null,
  proUntil: null,
  currentPeriodEnd: null,
  cancelAtPeriodEnd: false,
  paymentFailed: false,
  hasCustomer: false,
  checkoutAvailable: true,
  projects: { count: 0, limit: 1, paused: [] },
  limits: { free: { projects: 1, analysesPerProjectPerDay: 20 }, pro: { projects: 10, analysesPerProjectPerDay: 100 } },
});
const b = (over: Partial<BillingSummary>): BillingSummary => ({ ...base, ...over });

test("status line: free, renewing, canceling, grace, lapsed", () => {
  assert.equal(billingStatusLine(base).text, "You're on the Free plan.");
  const active = b({ plan: "pro", status: "active", proUntil: "2027-02-03T00:00:00Z", currentPeriodEnd: "2027-02-01T00:00:00Z" });
  assert.equal(billingStatusLine(active).text, "Pro renews on Feb 1, 2027.");
  assert.match(billingStatusLine({ ...active, cancelAtPeriodEnd: true, proUntil: "2027-02-01T00:00:00Z" }).text, /canceled and ends on Feb 1, 2027/);
  const grace = billingStatusLine({ ...active, status: "past_due", paymentFailed: true, proUntil: "2027-01-08T00:00:00Z" });
  assert.equal(grace.tone, "warn");
  assert.match(grace.text, /until Jan 8, 2027/);
  assert.equal(billingStatusLine(b({ status: "past_due", paymentFailed: true })).tone, "warn");
  assert.match(billingStatusLine(b({ status: "canceled" })).text, /has ended/);
});

test("buttons: upgrade only without a subscription; manage once a customer exists, even while Pro is closed", () => {
  assert.deepEqual(billingActions(base), { upgrade: true, manage: false });
  assert.deepEqual(billingActions(b({ plan: "pro", hasCustomer: true })), { upgrade: false, manage: true });
  assert.deepEqual(billingActions(b({ paymentFailed: true, hasCustomer: true })), { upgrade: false, manage: true }, "fix the card, don't subscribe twice");
  assert.deepEqual(billingActions(b({ status: "canceled", hasCustomer: true })), { upgrade: true, manage: true });
  assert.deepEqual(billingActions(b({ checkoutAvailable: false, hasCustomer: true })), { upgrade: false, manage: true });
  assert.deepEqual(billingActions(b({ checkoutAvailable: false })), { upgrade: false, manage: false });
});

test("plans are hidden while Pro is closed, except from people who already have a Stripe record", () => {
  assert.equal(showPlans(base), true);
  assert.equal(showPlans(b({ checkoutAvailable: false })), false);
  assert.equal(showPlans(b({ checkoutAvailable: false, hasCustomer: true })), true);
  assert.equal(showPlans(b({ checkoutAvailable: false, plan: "pro" })), true);
});

test("SECURITY: redirect URLs must be Stripe-hosted https pages", () => {
  assert.ok(BillingCheckoutResponseSchema.safeParse({ url: "https://checkout.stripe.com/c/pay/cs_test_1" }).success);
  assert.ok(BillingPortalResponseSchema.safeParse({ url: "https://billing.stripe.com/p/session/x" }).success);
  for (const url of ["https://evil.example/c", "http://checkout.stripe.com/c", "https://checkout.stripe.com.evil.example/", "javascript:alert(1)", "https://billing.stripe.com/x"]) {
    assert.equal(BillingCheckoutResponseSchema.safeParse({ url }).success, false, url);
  }
});
