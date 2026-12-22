import { ProjectCoverageSchema, ProjectSchema, ProjectUsageSchema, ScanPageSchema } from "@wafgap/shared";
import Link from "next/link";
import { notFound } from "next/navigation";
import { Suspense } from "react";
import { api } from "@/lib/api";
import { ApiError } from "@/lib/api-errors";
import { requireUser } from "@/lib/auth";
import { formatDate } from "@/lib/format";
import { scanInProgress } from "@/lib/first-run";
import { isUuid } from "@/lib/forms";
import { ErrorNote, Loading } from "../../components";
import { DeleteProject, ScanNow, Settings } from "./controls";
import { CoverageNotice } from "./coverage";
import { AutoRefresh } from "./auto-refresh";
import { UsageCard } from "./usage";

export default function ProjectPage(props: PageProps<"/projects/[id]">) {
  return (
    <Suspense fallback={<Loading />}>
      <Body params={props.params} searchParams={props.searchParams} />
    </Suspense>
  );
}

const CURSOR = /^[A-Za-z0-9_-]{1,500}$/;

async function Body({ params, searchParams }: { params: PageProps<"/projects/[id]">["params"]; searchParams: PageProps<"/projects/[id]">["searchParams"] }) {
  await requireUser();
  const { id } = await params;
  if (!isUuid(id)) notFound();
  const sp = await searchParams;
  const cursor = typeof sp.scans === "string" && CURSOR.test(sp.scans) ? sp.scans : null;

  let project, scans, usage, coverage;
  try {
    [project, scans, usage, coverage] = await Promise.all([
      api.get(`/projects/${id}`, ProjectSchema),
      api.get(`/projects/${id}/scans?limit=20${cursor ? `&cursor=${cursor}` : ""}`, ScanPageSchema),
      // Optional: a failure here (e.g. an API without /usage yet) must not take the page down.
      api.get(`/projects/${id}/usage`, ProjectUsageSchema).catch(() => null),
      // Optional too: without it the page simply shows no coverage notice.
      api.get(`/projects/${id}/coverage`, ProjectCoverageSchema).catch(() => null),
    ]);
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) notFound();
    return <ErrorNote error={err} />;
  }

  const scanning = !cursor && scanInProgress(scans.items[0], new Date());

  return (
    <div className="space-y-10">
      <header className="space-y-2">
        <p className="text-sm text-zinc-500">
          <Link href="/projects" className="hover:underline">Projects</Link> /
        </p>
        <div className="flex items-center justify-between">
          <h1 className="text-2xl font-semibold tracking-tight">{project.name}</h1>
          <div className="flex gap-2">
            <Link href={`/projects/${project.id}/events`} className="rounded border border-zinc-300 bg-white px-4 py-2 text-sm hover:bg-zinc-100">
              Blocked requests
            </Link>
            <Link href={`/projects/${project.id}/findings`} className="rounded bg-zinc-900 px-4 py-2 text-sm text-white hover:bg-zinc-700">
              Findings
            </Link>
          </div>
        </div>
        <dl className="grid max-w-3xl grid-cols-[10rem_1fr] gap-y-1 text-sm">
          <dt className="text-zinc-500">Repository</dt>
          <dd className="font-mono text-xs">{project.githubRepo} ({project.githubDefaultBranch})</dd>
          <dt className="text-zinc-500">Cloudflare zone</dt>
          <dd className="font-mono text-xs">{project.cloudflare.zoneId} · token ••••• saved</dd>
          <dt className="text-zinc-500">Hostnames</dt>
          <dd className="font-mono text-xs">{project.hostnames.join(", ")}</dd>
          <dt className="text-zinc-500">Polling</dt>
          <dd>{project.pollEnabled ? "on" : "paused"} · last polled {formatDate(project.lastPolledAt)}</dd>
          <dt className="text-zinc-500">Slack</dt>
          <dd>{project.slackWebhookConfigured ? "webhook configured" : "not configured"}</dd>
        </dl>
        {coverage && <CoverageNotice coverage={coverage} repo={project.githubRepo} />}
      </header>

      <section className="space-y-4">
        <h2 className="text-lg font-semibold">Usage today</h2>
        {usage ? <UsageCard usage={usage} now={new Date()} /> : <p className="text-sm text-zinc-500">Usage is unavailable right now.</p>}
      </section>

      <section className="space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-lg font-semibold">Scans</h2>
          <ScanNow projectId={project.id} />
        </div>
        {scanning && (
          <p role="status" className="text-sm text-zinc-600">
            Reading your blocked requests from Cloudflare. This page updates by itself.
            <AutoRefresh />
          </p>
        )}
        {scans.items.length === 0 ? (
          <p className="text-sm text-zinc-500">No scans yet. WAFGap checks for new blocked requests about every 15 minutes, or press Scan now.</p>
        ) : (
          <table className="w-full border-collapse bg-white text-sm">
            <thead>
              <tr className="border-b border-zinc-200 text-left text-zinc-500">
                <th className="px-3 py-2 font-medium">Created</th>
                <th className="px-3 py-2 font-medium">Trigger</th>
                <th className="px-3 py-2 font-medium">Status</th>
                <th className="px-3 py-2 text-right font-medium">Events fetched</th>
                <th className="px-3 py-2 text-right font-medium">New</th>
                <th className="px-3 py-2 text-right font-medium">Findings</th>
                <th className="px-3 py-2 font-medium">Error</th>
              </tr>
            </thead>
            <tbody>
              {scans.items.map((s) => (
                <tr key={s.id} className="border-b border-zinc-100 align-top">
                  <td className="px-3 py-2 whitespace-nowrap text-zinc-600">{formatDate(s.createdAt)}</td>
                  <td className="px-3 py-2">{s.trigger}</td>
                  <td className="px-3 py-2">{s.status}</td>
                  <td className="px-3 py-2 text-right tabular-nums">{s.eventsFetched}</td>
                  <td className="px-3 py-2 text-right tabular-nums">{s.eventsInserted}</td>
                  <td className="px-3 py-2 text-right tabular-nums">{s.findingsTouched}</td>
                  <td className="px-3 py-2 font-mono text-xs text-red-700">{s.error}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <div className="flex gap-4 text-sm">
          {cursor && <Link href={`/projects/${project.id}`} className="underline">Newest scans</Link>}
          {scans.nextCursor && <Link href={`/projects/${project.id}?scans=${scans.nextCursor}`} className="underline">Older scans</Link>}
        </div>
      </section>

      <section className="space-y-4">
        <h2 className="text-lg font-semibold">Settings</h2>
        <Settings project={project} />
      </section>

      <section className="space-y-4">
        <h2 className="text-lg font-semibold text-red-800">Delete</h2>
        <DeleteProject projectId={project.id} />
      </section>
    </div>
  );
}
