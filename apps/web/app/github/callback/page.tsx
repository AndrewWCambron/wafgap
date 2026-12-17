import { LinkInstallationsResponseSchema } from "@wafgap/shared";
import Link from "next/link";
import { Suspense } from "react";
import { api } from "@/lib/api";
import { requireUser } from "@/lib/auth";
import { parseCallbackParams } from "@/lib/github";
import { ErrorNote, Loading } from "../../components";

const REASONS = {
  not_org_admin: "Only an owner of this organization can link it. Ask an owner to link it from their WAFGap account.",
  other_account: "This installation belongs to a different GitHub account.",
  linked_to_another_user: "This installation is already linked to another WAFGap account.",
} as const;

export default function CallbackPage(props: PageProps<"/github/callback">) {
  return (
    <section className="space-y-6">
      <h1 className="text-2xl font-semibold tracking-tight">Linking GitHub</h1>
      <Suspense fallback={<Loading />}>
        <LinkResult searchParams={props.searchParams} />
      </Suspense>
    </section>
  );
}

/**
 * Safe as a GET: the state is signed by the API and bound to this user, so a link someone else
 * crafted can't link anything to this account.
 */
async function LinkResult({ searchParams }: { searchParams: PageProps<"/github/callback">["searchParams"] }) {
  await requireUser();
  const params = parseCallbackParams(await searchParams);
  if (!params) return <p className="text-sm text-zinc-600">This page is opened by GitHub after you sign in. <Link href="/github" className="underline">Back to GitHub</Link></p>;
  if ("error" in params) return <p className="text-sm text-zinc-600">GitHub sign-in was cancelled ({params.error}). <Link href="/github" className="underline">Try again</Link></p>;

  let result;
  try {
    result = await api.post("/github/installations", params, LinkInstallationsResponseSchema);
  } catch (err) {
    return (
      <div className="space-y-3">
        <ErrorNote error={err} />
        <Link href="/github/setup" className="text-sm underline">Start again</Link>
      </div>
    );
  }
  return (
    <div className="space-y-4 text-sm">
      {result.linked.length > 0 ? (
        <p>Linked: {result.linked.map((i) => i.accountLogin).join(", ")}.</p>
      ) : (
        <p>No installations were linked.</p>
      )}
      {result.skipped.length > 0 && (
        <ul className="list-disc space-y-1 pl-5 text-zinc-600">
          {result.skipped.map((s) => (
            <li key={s.installationId}>
              {s.accountLogin}: {REASONS[s.reason]}
            </li>
          ))}
        </ul>
      )}
      <Link href="/github" className="underline">Back to GitHub</Link>
    </div>
  );
}
