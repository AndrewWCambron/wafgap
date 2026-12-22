import { BillingSummarySchema, GitHubInstallationListSchema, InstallationRepositoryListSchema } from "@wafgap/shared";
import Link from "next/link";
import { Suspense } from "react";
import { api } from "@/lib/api";
import { requireUser } from "@/lib/auth";
import { ErrorNote, Loading } from "../../components";
import { inputClass, secondaryButton } from "../../form-ui";
import { NewProjectForm } from "./form";

export default function NewProjectPage(props: PageProps<"/projects/new">) {
  return (
    <section className="space-y-6">
      <h1 className="text-2xl font-semibold tracking-tight">New project</h1>
      <Suspense fallback={<Loading />}>
        <Body searchParams={props.searchParams} />
      </Suspense>
    </section>
  );
}

async function Body({ searchParams }: { searchParams: PageProps<"/projects/new">["searchParams"] }) {
  await requireUser();
  const sp = await searchParams;
  let installations, billing;
  try {
    const [list, b] = await Promise.all([api.get("/github/installations", GitHubInstallationListSchema), api.get("/billing", BillingSummarySchema)]);
    installations = list.items.filter((i) => !i.suspended);
    billing = b;
  } catch (err) {
    return <ErrorNote error={err} />;
  }
  // The API enforces the limit (409); this only saves filling in the form for nothing.
  if (billing.projects.count >= billing.projects.limit) {
    return (
      <p className="max-w-2xl text-sm text-zinc-700">
        {billing.plan === "pro"
          ? `You've reached the Pro plan's ${billing.projects.limit} projects. Delete one to add another.`
          : `Each account includes ${billing.limits.free.projects} project. Delete it to add another. `}
        {billing.plan === "free" && billing.checkoutAvailable && (
          <>
            <Link href="/account" className="underline">
              Upgrade to Pro
            </Link>{" "}
            for up to {billing.limits.pro.projects} projects and more code analyses per day.
          </>
        )}
      </p>
    );
  }
  if (installations.length === 0) {
    return (
      <p className="text-sm text-zinc-600">
        First <Link href="/github" className="underline">install and link the GitHub App</Link> on the repository you want analyzed.
      </p>
    );
  }

  // Only an id from the user's own list is used in an API path.
  const requested = typeof sp.installation === "string" ? Number(sp.installation) : NaN;
  const selected = installations.find((i) => i.installationId === requested) ?? (installations.length === 1 ? installations[0] : undefined);

  let repos = null;
  let repoError: unknown = null;
  if (selected) {
    try {
      repos = await api.get(`/github/installations/${selected.installationId}/repositories`, InstallationRepositoryListSchema);
    } catch (err) {
      repoError = err;
    }
  }

  return (
    <div className="space-y-6">
      {installations.length > 1 && (
        <form method="get" className="flex max-w-2xl items-end gap-3">
          <label className="block flex-1 space-y-1 text-sm">
            <span className="font-medium">GitHub account</span>
            <select name="installation" defaultValue={selected?.installationId ?? ""} className={inputClass}>
              <option value="" disabled>
                Choose an installation
              </option>
              {installations.map((i) => (
                <option key={i.installationId} value={i.installationId}>
                  {i.accountLogin}
                </option>
              ))}
            </select>
          </label>
          <button className={secondaryButton}>Choose</button>
        </form>
      )}
      {repoError ? <ErrorNote error={repoError} /> : null}
      {selected && repos && repos.items.length === 0 && (
        <p className="text-sm text-zinc-600">
          The app can&apos;t see any repositories on {selected.accountLogin}. Add one in the installation&apos;s settings on GitHub.
        </p>
      )}
      {selected && repos && repos.items.length > 0 && <NewProjectForm installationId={selected.installationId} repos={repos.items} />}
    </div>
  );
}
