"use client";

import { useActionState } from "react";
import { IDLE } from "@/lib/forms";
import { primaryButton, ResultNote, secondaryButton } from "../form-ui";
import { openBillingPortal, startCheckout } from "./actions";

/** Upgrade: Stripe Checkout. Both actions redirect to a Stripe-hosted page on success. */
export function UpgradeForm() {
  const [result, action, pending] = useActionState(startCheckout, IDLE);
  return (
    <form action={action} className="space-y-2">
      <button type="submit" className={primaryButton} disabled={pending}>
        {pending ? "Opening checkout…" : "Upgrade to Pro"}
      </button>
      <ResultNote result={result} />
    </form>
  );
}

/** Manage: the Stripe Customer Portal (cancel, update the card, invoices). */
export function ManageBillingForm({ label = "Manage billing" }: { label?: string }) {
  const [result, action, pending] = useActionState(openBillingPortal, IDLE);
  return (
    <form action={action} className="space-y-2">
      <button type="submit" className={secondaryButton} disabled={pending}>
        {pending ? "Opening…" : label}
      </button>
      <ResultNote result={result} />
    </form>
  );
}
