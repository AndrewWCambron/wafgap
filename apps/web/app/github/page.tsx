import { GitHubInstallationListSchema } from "@wafgap/shared";
import { Suspense } from "react";
import { api } from "@/lib/api";
import { requireUser } from "@/lib/auth";
import { env } from "@/lib/env";
import { installUrl } from "@/lib/github";
import { ErrorNote, Loading } from "../components";

export default function GitHubPage() {
  return (
    <section className="space-y-6">
      <h1 className="text-2xl font-semibold tracking-tight">GitHub</h1>
      <Suspense fallback={<Loading />}>
        <Installations />
      </Suspense>
    </section>
  );
}

async function Installations() {
  await requireUser();
  let items;
  try {
    items = (await api.get("/github/installations", GitHubInstallationListSchema)).items;
  } catch (err) {
    return <ErrorNote error={err} />;
  }
  return (
    <div className="space-y-6">
      <p className="max-w-2xl text-sm text-zinc-600">
        Install the WAFGap GitHub App on the repositories you want analyzed. After installing, GitHub asks you to sign in
        once so we can confirm the installation is yours. Only installations on your own account can be linked for now.
      </p>
      <div className="flex gap-3">
        <a href={installUrl(env().GITHUB_APP_SLUG)} className="rounded bg-zinc-900 px-4 py-2 text-sm text-white hover:bg-zinc-700">
          Install the GitHub App
        </a>
        <a href="/github/setup" className="rounded border border-zinc-300 bg-white px-4 py-2 text-sm hover:bg-zinc-100">
          Link an existing installation
        </a>
      </div>
      {items.length === 0 ? (
        <p className="text-sm text-zinc-500">No installations linked yet.</p>
      ) : (
        <ul className="divide-y divide-zinc-100 rounded border border-zinc-200 bg-white text-sm">
          {items.map((i) => (
            <li key={i.installationId} className="flex items-center gap-3 px-4 py-3">
              <span className="font-medium">{i.accountLogin}</span>
              <span className="text-zinc-500">{i.accountType}</span>
              {i.suspended && <span className="rounded bg-amber-100 px-2 py-0.5 text-xs text-amber-800">suspended</span>}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
