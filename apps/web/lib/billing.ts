import type { BillingSummary } from "@wafgap/shared";

/** A short UTC date for billing notes ("Jan 31, 2027"). */
export function billingDate(iso: string): string {
  return new Date(iso).toLocaleDateString("en-US", { year: "numeric", month: "short", day: "numeric", timeZone: "UTC" });
}

/**
 * One line describing the caller's plan state, from GET /billing. Pure, for the account page.
 * `tone` picks the color: a failed payment or an ended subscription is a warning.
 */
export function billingStatusLine(b: BillingSummary): { text: string; tone: "ok" | "warn" | "info" } {
  if (b.plan === "pro") {
    if (b.paymentFailed && b.proUntil) {
      return { text: `Your last payment failed. Pro stays on until ${billingDate(b.proUntil)} while we retry; update your card to keep it.`, tone: "warn" };
    }
    if (b.cancelAtPeriodEnd && b.proUntil) return { text: `Pro is canceled and ends on ${billingDate(b.proUntil)}. You can renew it until then.`, tone: "info" };
    if (b.currentPeriodEnd) return { text: `Pro renews on ${billingDate(b.currentPeriodEnd)}.`, tone: "ok" };
    return { text: "Pro is active.", tone: "ok" };
  }
  if (b.paymentFailed) return { text: "Your Pro payment failed and the grace period is over. Update your card to restore Pro.", tone: "warn" };
  if (b.status === "incomplete") return { text: "Your Pro payment hasn't completed yet. It can take a few minutes.", tone: "info" };
  if (b.status === "canceled") return { text: "Your Pro subscription has ended. You're on the Free plan.", tone: "info" };
  return { text: "You're on the Free plan.", tone: "info" };
}

/** Plans are only mentioned when Pro can be bought or this user has something to manage (DECISIONS #67). */
export const showPlans = (b: BillingSummary): boolean => b.checkoutAvailable || b.plan === "pro" || b.hasCustomer;

/** Which billing buttons to show: one subscription per user, managed in the portal once it exists. */
export function billingActions(b: BillingSummary): { upgrade: boolean; manage: boolean } {
  const subscribed = b.plan === "pro" || b.paymentFailed;
  return { upgrade: b.checkoutAvailable && !subscribed, manage: b.hasCustomer };
}
