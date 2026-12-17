import Link from "next/link";
import { Suspense } from "react";
import { MeSettingsSchema } from "@wafgap/shared";
import { api } from "@/lib/api";
import { requireUser } from "@/lib/auth";
import { ErrorNote, Loading } from "../components";
import { EmailDigestForm } from "./email-form";
import { DeleteAccountForm } from "./delete-form";

export default function AccountPage() {
  return (
    <section className="space-y-6">
      <h1 className="text-2xl font-semibold tracking-tight">Account</h1>
      <Suspense fallback={<Loading />}>
        <Account />
      </Suspense>
    </section>
  );
}

async function Account() {
  await requireUser();
  let settings;
  try {
    settings = await api.get("/me/settings", MeSettingsSchema);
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
            <li>Server logs, which never contain tokens or code, expire within 14 days.</li>
          </ul>
        </div>
        <DeleteAccountForm />
      </div>
    </div>
  );
}
