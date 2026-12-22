import { DependencyFindingPageSchema, FindingPageSchema, FindingStatusSchema, ProjectCoverageSchema, ProjectSchema, ScanPageSchema, VerdictValueSchema } from "@wafgap/shared";
import Link from "next/link";
import { notFound } from "next/navigation";
import { Suspense } from "react";
import { api } from "@/lib/api";
import { ApiError } from "@/lib/api-errors";
import { requireUser } from "@/lib/auth";
import { formatDate } from "@/lib/format";
import { firstRunNotice } from "@/lib/first-run";
import { isUuid } from "@/lib/forms";
import { exposureBadge, findingBadge, STATUS_LABELS, verdictBadge } from "@/lib/verdicts";
import { Pill, Untrusted } from "../../../badges";
import { ErrorNote, Loading } from "../../../components";
import { ExampleFinding } from "../../../landing/sections";
import { AutoRefresh } from "../auto-refresh";
import { inputClass, secondaryButton } from "../../../form-ui";

type Props = PageProps<"/projects/[id]/findings">;
const CURSOR = /^[A-Za-z0-9_-]{1,500}$/;

export default function FindingsPage(props: Props) {
  return (
    <Suspense fallback={<Loading />}>
      <Body params={props.params} searchParams={props.searchParams} />
    </Suspense>
  );
}

async function Body({ params, searchParams }: { params: Props["params"]; searchParams: Props["searchParams"] }) {
  await requireUser();
  const { id } = await params;
  if (!isUuid(id)) notFound();
  const sp = await searchParams;
  // Filters are validated here; anything else in the URL is dropped.
  const verdict = VerdictValueSchema.safeParse(sp.verdict).data;
  const status = FindingStatusSchema.safeParse(sp.status).data;
  const cursor = typeof sp.cursor === "string" && CURSOR.test(sp.cursor) ? sp.cursor : undefined;
  const query = new URLSearchParams({ limit: "50", ...(verdict && { verdict }), ...(status && { status }), ...(cursor && { cursor }) });
  const filterQuery = new URLSearchParams({ ...(verdict && { verdict }), ...(status && { status }) });

  let project, findings, deps;
  try {
    [project, findings, deps] = await Promise.all([
      api.get(`/projects/${id}`, ProjectSchema),
      api.get(`/projects/${id}/findings?${query}`, FindingPageSchema),
      api.get(`/projects/${id}/dependency-findings?limit=50`, DependencyFindingPageSchema),
    ]);
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) notFound();
    return <ErrorNote error={err} />;
  }

  const filtered = Boolean(verdict || status);

  return (
    <div className="space-y-10">
      <header className="space-y-1">
        <p className="text-sm text-zinc-500">
          <Link href="/projects" className="hover:underline">Projects</Link> /{" "}
          <Link href={`/projects/${id}`} className="hover:underline">{project.name}</Link> /
        </p>
        <h1 className="text-2xl font-semibold tracking-tight">Findings</h1>
        <p className="max-w-3xl text-sm text-zinc-600">
          One row per route, method and attack class that the WAF blocked. The verdict is an LLM&apos;s reading of the route&apos;s code; the event count is what Cloudflare actually blocked.
        </p>
      </header>

      <section className="space-y-4">
        <form method="get" className="flex flex-wrap items-end gap-3">
          <label className="space-y-1 text-sm">
            <span className="block text-zinc-500">Verdict</span>
            <select name="verdict" defaultValue={verdict ?? ""} className={`${inputClass} w-48`}>
              <option value="">Any</option>
              {VerdictValueSchema.options.map((v) => (
                <option key={v} value={v}>{verdictBadge(v).label}</option>
              ))}
            </select>
          </label>
          <label className="space-y-1 text-sm">
            <span className="block text-zinc-500">Status</span>
            <select name="status" defaultValue={status ?? ""} className={`${inputClass} w-48`}>
              <option value="">Any</option>
              {Object.entries(STATUS_LABELS).map(([v, label]) => (
                <option key={v} value={v}>{label}</option>
              ))}
            </select>
          </label>
          <button className={secondaryButton}>Filter</button>
        </form>

        {findings.items.length === 0 ? (
          filtered || cursor ? (
            <p className="text-sm text-zinc-500">No findings{filtered ? " match these filters" : " on this page"}.</p>
          ) : (
            <Suspense fallback={<Loading />}>
              <NoFindings projectId={id} />
            </Suspense>
          )
        ) : (
          <table className="w-full border-collapse bg-white text-sm">
            <thead>
              <tr className="border-b border-zinc-200 text-left text-zinc-500">
                <th className="px-3 py-2 font-medium">Verdict</th>
                <th className="px-3 py-2 font-medium">Route</th>
                <th className="px-3 py-2 font-medium">Attack</th>
                <th className="px-3 py-2 text-right font-medium">Blocked events</th>
                <th className="px-3 py-2 font-medium">Last seen</th>
                <th className="px-3 py-2 font-medium">Status</th>
              </tr>
            </thead>
            <tbody>
              {findings.items.map((f) => (
                <tr key={f.id} className="border-b border-zinc-100 align-top">
                  <td className="px-3 py-2">
                    <Pill badge={findingBadge(f)} />
                    {f.injectionSuspected && <span className="ml-2 text-xs text-red-700" title="Possible prompt injection in the attack data or code">⚠ injection?</span>}
                  </td>
                  <td className="px-3 py-2">
                    <Link href={`/projects/${id}/findings/${f.id}`} className="hover:underline">
                      <span className="font-mono text-xs">{f.method}</span> <Untrusted value={f.routePattern} max={60} />
                    </Link>
                  </td>
                  <td className="px-3 py-2">{f.attackClass}</td>
                  <td className="px-3 py-2 text-right tabular-nums">{f.eventCount}</td>
                  <td className="px-3 py-2 whitespace-nowrap text-zinc-600">{formatDate(f.lastSeen)}</td>
                  <td className="px-3 py-2">{STATUS_LABELS[f.status]}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <div className="flex gap-4 text-sm">
          {cursor && <Link href={`/projects/${id}/findings?${filterQuery}`} className="underline">Back to start</Link>}
          {findings.nextCursor && (
            <Link href={`/projects/${id}/findings?${new URLSearchParams({ ...Object.fromEntries(filterQuery), cursor: findings.nextCursor })}`} className="underline">
              Next
            </Link>
          )}
        </div>
      </section>

      <section className="space-y-4">
        <h2 className="text-lg font-semibold">Dependency exposure</h2>
        <p className="max-w-3xl text-sm text-zinc-600">
          Managed WAF rules that name a CVE or GHSA, checked against the versions in your lockfiles. When a package is exposed, the WAF is its only protection.
        </p>
        {deps.items.length === 0 ? (
          <p className="text-sm text-zinc-500">No managed rules naming a vulnerability have fired yet.</p>
        ) : (
          <table className="w-full border-collapse bg-white text-sm">
            <thead>
              <tr className="border-b border-zinc-200 text-left text-zinc-500">
                <th className="px-3 py-2 font-medium">Vulnerability</th>
                <th className="px-3 py-2 font-medium">Result</th>
                <th className="px-3 py-2 font-medium">Packages</th>
                <th className="px-3 py-2 text-right font-medium">Blocked events</th>
                <th className="px-3 py-2 font-medium">Last seen</th>
              </tr>
            </thead>
            <tbody>
              {deps.items.map((d) => (
                <tr key={d.id} className="border-b border-zinc-100 align-top">
                  <td className="px-3 py-2">
                    <div className="font-mono text-xs">{d.vulnId}</div>
                    {d.osvSummary && <div className="mt-1 max-w-md text-xs text-zinc-600">{d.osvSummary}</div>}
                  </td>
                  <td className="px-3 py-2"><Pill badge={exposureBadge(d.exposure)} /></td>
                  <td className="px-3 py-2 text-xs">
                    {d.exposures.length === 0 ? (
                      <span className="text-zinc-400">–</span>
                    ) : (
                      <ul className="space-y-1">
                        {d.exposures.map((e) => (
                          <li key={`${e.lockfile}:${e.name}:${e.installedVersion}`}>
                            <span className="font-mono">{e.name}@{e.installedVersion}</span>
                            {e.fixedIn ? <> → upgrade to <span className="font-mono">{e.fixedIn}</span></> : " (no fixed version)"}
                            <span className="text-zinc-500"> in {e.lockfile}</span>
                          </li>
                        ))}
                      </ul>
                    )}
                  </td>
                  <td className="px-3 py-2 text-right tabular-nums">{d.eventCount}</td>
                  <td className="px-3 py-2 whitespace-nowrap text-zinc-600">{formatDate(d.lastSeen)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}

/** Says why the list is empty (still scanning, nothing blocked, only scanner noise) and shows what a finding looks like. */
async function NoFindings({ projectId }: { projectId: string }) {
  await requireUser();
  // Both optional: without them the notice falls back to a plain "No findings yet".
  const [scans, coverage] = await Promise.all([
    api.get(`/projects/${projectId}/scans?limit=1`, ScanPageSchema).catch(() => null),
    api.get(`/projects/${projectId}/coverage`, ProjectCoverageSchema).catch(() => null),
  ]);
  const notice = firstRunNotice({ latestScan: scans?.items[0], coverage, now: new Date() });
  return (
    <div className="space-y-6">
      <div role="status" className="max-w-3xl space-y-2 rounded border border-zinc-200 bg-white p-4 text-sm text-zinc-700">
        <p className="font-medium text-zinc-900">{notice.title}</p>
        <p>{notice.body}</p>
        <p className="flex gap-4">
          <Link href={`/projects/${projectId}`} className="underline">Project and scans</Link>
          <Link href={`/projects/${projectId}/events`} className="underline">Blocked requests</Link>
        </p>
        {notice.scanning && <AutoRefresh />}
      </div>
      <div className="max-w-xl space-y-2">
        <h3 className="text-sm font-medium text-zinc-500">Example: what a finding looks like (not from your project)</h3>
        <ExampleFinding />
      </div>
    </div>
  );
}
