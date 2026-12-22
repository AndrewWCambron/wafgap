import Link from "next/link";
import { Suspense } from "react";
import { BillingSummarySchema, MeSettingsSchema, type BillingSummary } from "@wafgap/shared";
import { api } from "@/lib/api";
import { requireUser } from "@/lib/auth";
import { billingActions, billingStatusLine, showPlans } from "@/lib/billing";
import { ErrorNote, Loading } from "../components";
import { EmailDigestForm } from "./email-form";
import { DeleteAccountForm } from "./delete-form";
import { ManageBillingForm, UpgradeForm } from "./billing-form";

export default function AccountPage(props: PageProps<"/account">) {
  return (
    <section className="space-y-6">
      <h1 className="text-2xl font-semibold tracking-tight">Account</h1>
      <Suspense fallback={<Loading />}>
        <Account searchParams={props.searchParams} />
      </Suspense>
    </section>
  );
}

async function Account({ searchParams }: { searchParams: PageProps<"/account">["searchParams"] }) {
  await requireUser();
  const returned = (await searchParams).billing;
  let settings, billing;
  try {
    [settings, billing] = await Promise.all([api.get("/me/settings", MeSettingsSchema), api.get("/billing", BillingSummarySchema)]);
  } catch (err) {
    return <ErrorNote error={err} />;
  }
  return (
    <div className="max-w-2xl space-y-6">
      <p className="text-sm text-zinc-600">
        To change your name, email or sign-in methods, use the account menu in the top right. What we store and for how long:{" "}
        <Link href="/privacy" className="underline">
          privacy policy
        </Link>
        .
      </p>
      <Billing billing={billing} returned={typeof returned === "string" ? returned : undefined} />
      <div className="space-y-4 rounded-lg border border-zinc-200 bg-white p-5">
        <h2 className="text-lg font-semibold">Weekly email</h2>
        <p className="text-sm text-zinc-700">
          Every Monday: blocked requests, new findings and the endpoints that look exposed, for all your projects. Sent to your sign-in email, and only
          in weeks with activity. No attack data, code or analysis text.
        </p>
        <EmailDigestForm enabled={settings.emailDigest} />
      </div>
      <div className="space-y-4 rounded-lg border border-red-200 bg-white p-5">
        <h2 className="text-lg font-semibold">Delete your account</h2>
        <div className="space-y-2 text-sm text-zinc-700">
          <p>This permanently deletes, right away:</p>
          <ul className="list-disc space-y-1 pl-5">
            <li>all your projects, with their encrypted Cloudflare tokens and Slack webhooks</li>
            <li>every stored firewall event, finding, analysis, scan and dependency finding</li>
            <li>your linked GitHub installations and your WAFGap sign-in</li>
          </ul>
          <p>It can&apos;t be undone. What stays:</p>
          <ul className="list-disc space-y-1 pl-5">
            <li>
              The WAFGap GitHub App stays installed until you remove it in{" "}
              <a href="https://github.com/settings/installations" className="underline" target="_blank" rel="noopener noreferrer">
                GitHub&apos;s installation settings
              </a>
              .
            </li>
            <li>Issues WAFGap opened stay in your repositories. Close or delete them on GitHub if you like.</li>
            <li>Database backups that still hold your data expire within about 14 days.</li>
            <li>Server logs, which never contain tokens or code, expire within 14 days.</li>
            {showPlans(billing) && (
              <li>A Pro subscription is canceled immediately, with no refund for the rest of the period. Stripe keeps its payment records as the law requires.</li>
            )}
          </ul>
        </div>
        <DeleteAccountForm />
      </div>
    </div>
  );
}

const TONE = { ok: "text-green-800", warn: "text-red-700", info: "text-zinc-700" } as const;

/**
 * M9: plan, limits and the Stripe buttons. The plan shown is the API's (set only by Stripe's signed
 * webhook); returning from Checkout just says it may take a moment.
 */
function Billing({ billing, returned }: { billing: BillingSummary; returned: string | undefined }) {
  const status = billingStatusLine(billing);
  const actions = billingActions(billing);
  const { free, pro } = billing.limits;
  if (!showPlans(billing)) {
    return (
      <div className="space-y-2 rounded-lg border border-zinc-200 bg-white p-5">
        <h2 className="text-lg font-semibold">Usage</h2>
        <p className="text-sm text-zinc-700">
          WAFGap is free: {free.projects} project per account, with up to {free.analysesPerProjectPerDay} code analyses a day. You&apos;re using{" "}
          {billing.projects.count} of {billing.projects.limit}.
        </p>
      </div>
    );
  }
  return (
    <div className="space-y-4 rounded-lg border border-zinc-200 bg-white p-5">
      <h2 className="text-lg font-semibold">Plan: {billing.plan === "pro" ? "Pro" : "Free"}</h2>
      {returned === "success" && billing.plan === "free" && (
        <p role="status" className="text-sm text-green-800">
          Thanks! Stripe is confirming your payment. Reload in a few seconds to see Pro.
        </p>
      )}
      <p className={`text-sm ${TONE[status.tone]}`}>{status.text}</p>
      <ul className="list-disc space-y-1 pl-5 text-sm text-zinc-700">
        <li>
          Free: {free.projects} project, up to {free.analysesPerProjectPerDay} code analyses per project per day.
        </li>
        <li>
          Pro: up to {pro.projects} projects, up to {pro.analysesPerProjectPerDay} code analyses per project per day.
        </li>
        <li>
          You&apos;re using {billing.projects.count} of {billing.projects.limit} project{billing.projects.limit === 1 ? "" : "s"}
          {billing.projects.paused.length > 0 && <>; {billing.projects.paused.length} paused until you upgrade or delete projects</>}.
        </li>
      </ul>
      {(actions.upgrade || actions.manage) && (
        <div className="flex flex-wrap gap-3">
          {actions.upgrade && <UpgradeForm />}
          {actions.manage && <ManageBillingForm label={billing.paymentFailed ? "Update payment method" : "Manage billing"} />}
        </div>
      )}
      {!billing.checkoutAvailable && <p className="text-sm text-zinc-500">Upgrades are closed to new subscribers.</p>}
      <p className="text-xs text-zinc-500">
        Pro is sold through Link, Stripe&apos;s merchant of record service, which handles payment, tax and receipts. WAFGap never sees your card. Tax is added at checkout where it applies.
      </p>
    </div>
  );
}
