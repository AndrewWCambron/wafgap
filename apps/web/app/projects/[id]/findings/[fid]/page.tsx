import { AttackEventPageSchema, FindingSchema, ProjectSchema, ProjectUsageSchema } from "@wafgap/shared";
import Link from "next/link";
import { notFound } from "next/navigation";
import { Suspense } from "react";
import { api } from "@/lib/api";
import { ApiError } from "@/lib/api-errors";
import { requireUser } from "@/lib/auth";
import { formatDate } from "@/lib/format";
import { isUuid } from "@/lib/forms";
import { blobUrl, issueUrl } from "@/lib/github";
import { findingBadge, notAnalyzedReason } from "@/lib/verdicts";
import { Pill, Untrusted } from "../../../../badges";
import { ErrorNote, Loading } from "../../../../components";
import { StatusForm } from "../status-form";

type Props = PageProps<"/projects/[id]/findings/[fid]">;

export default function FindingPage(props: Props) {
  return (
    <Suspense fallback={<Loading />}>
      <Body params={props.params} />
    </Suspense>
  );
}

async function Body({ params }: { params: Props["params"] }) {
  await requireUser();
  const { id, fid } = await params;
  if (!isUuid(id) || !isUuid(fid)) notFound();

  let project, finding, events, usage;
  try {
    [project, finding, events, usage] = await Promise.all([
      api.get(`/projects/${id}`, ProjectSchema),
      api.get(`/projects/${id}/findings/${fid}`, FindingSchema),
      api.get(`/projects/${id}/events?findingId=${fid}&limit=20`, AttackEventPageSchema),
      // Optional: a failure here (e.g. an API without /usage yet) must not take the page down.
      api.get(`/projects/${id}/usage`, ProjectUsageSchema).catch(() => null),
    ]);
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) notFound();
    return <ErrorNote error={err} />;
  }
  const reason = notAnalyzedReason(finding, usage, new Date());

  return (
    <div className="space-y-8">
      <header className="space-y-2">
        <p className="text-sm text-zinc-500">
          <Link href="/projects" className="hover:underline">Projects</Link> /{" "}
          <Link href={`/projects/${id}`} className="hover:underline">{project.name}</Link> /{" "}
          <Link href={`/projects/${id}/findings`} className="hover:underline">Findings</Link> /
        </p>
        <h1 className="flex flex-wrap items-center gap-3 text-xl font-semibold tracking-tight">
          <span className="font-mono">{finding.method}</span>
          <span className="break-all font-mono">{finding.routePattern}</span>
          <span className="text-base font-normal text-zinc-500">{finding.attackClass}</span>
        </h1>
        <div className="flex flex-wrap items-center gap-3 text-sm">
          <Pill badge={findingBadge(finding)} />
          {finding.confidence && <span className="text-zinc-600">{finding.confidence} confidence</span>}
          <span className="text-zinc-600">
            <strong className="tabular-nums">{finding.eventCount}</strong> blocked events · first {formatDate(finding.firstSeen)} · last {formatDate(finding.lastSeen)}
          </span>
        </div>
      </header>

      {finding.injectionSuspected && (
        <p role="alert" className="max-w-3xl rounded border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">
          Possible prompt injection: the attack data or the code contains text that looks like instructions to the model. Treat this verdict with suspicion and check the code yourself.
        </p>
      )}

      <section className="max-w-3xl space-y-3">
        <h2 className="text-lg font-semibold">Analysis</h2>
        {reason !== null ? (
          <p className="text-sm text-zinc-600">{reason}</p>
        ) : (
          <>
            {/* LLM output: plain text, never HTML or markdown. */}
            <p className="whitespace-pre-wrap text-sm">{finding.reasoning}</p>
            {finding.suggestedFix && (
              <div className="space-y-1">
                <h3 className="text-sm font-medium">Suggested fix</h3>
                <p className="whitespace-pre-wrap text-sm">{finding.suggestedFix}</p>
              </div>
            )}
            <p className="text-xs text-zinc-500">
              {finding.model} · prompt {finding.promptVersion} · commit {finding.analyzedCommitSha?.slice(0, 7) ?? "?"} · {formatDate(finding.analyzedAt)}
            </p>
          </>
        )}
      </section>

      {finding.codeRefs.length > 0 && (
        <section className="max-w-3xl space-y-3">
          <h2 className="text-lg font-semibold">Evidence</h2>
          <ul className="space-y-2 text-sm">
            {finding.codeRefs.map((r) => {
              const href = blobUrl(project.githubRepo, finding.analyzedCommitSha, r.file, r.startLine, r.endLine);
              const label = `${r.file}:${r.startLine}${r.endLine > r.startLine ? `-${r.endLine}` : ""}`;
              return (
                <li key={`${r.file}:${r.startLine}:${r.endLine}`}>
                  {href ? (
                    <a href={href} target="_blank" rel="noopener noreferrer" className="font-mono text-xs underline">{label}</a>
                  ) : (
                    <span className="font-mono text-xs">{label}</span>
                  )}
                  <span className="text-zinc-600"> {r.note}</span>
                </li>
              );
            })}
          </ul>
        </section>
      )}

      <section className="space-y-3">
        <h2 className="text-lg font-semibold">Status</h2>
        <StatusForm projectId={id} findingId={finding.id} status={finding.status} />
        {issueUrl(project.githubRepo, finding.githubIssueNumber) && (
          <p className="text-sm">
            <a href={issueUrl(project.githubRepo, finding.githubIssueNumber)!} target="_blank" rel="noopener noreferrer" className="underline">
              GitHub issue #{finding.githubIssueNumber}
            </a>{" "}
            <span className="text-zinc-500">(closed or reopened when you change the status)</span>
          </p>
        )}
      </section>

      <section className="space-y-3">
        <h2 className="text-lg font-semibold">Recent blocked requests</h2>
        {events.items.length === 0 ? (
          <p className="text-sm text-zinc-500">No events stored for this finding (old events are pruned).</p>
        ) : (
          <table className="w-full border-collapse bg-white text-sm">
            <thead>
              <tr className="border-b border-zinc-200 text-left text-zinc-500">
                <th className="px-3 py-2 font-medium">When</th>
                <th className="px-3 py-2 font-medium">Path and query</th>
                <th className="px-3 py-2 font-medium">Rule</th>
                <th className="px-3 py-2 font-medium">User agent</th>
                <th className="px-3 py-2 font-medium">Country</th>
              </tr>
            </thead>
            <tbody>
              {events.items.map((e) => (
                <tr key={e.id} className="border-b border-zinc-100 align-top">
                  <td className="px-3 py-2 whitespace-nowrap text-zinc-600">{formatDate(e.occurredAt)}</td>
                  <td className="px-3 py-2"><Untrusted value={`${e.path}${e.query ?? ""}`} max={100} /></td>
                  <td className="px-3 py-2"><Untrusted value={e.ruleDescription ?? e.ruleId} max={50} /></td>
                  <td className="px-3 py-2"><Untrusted value={e.userAgent} max={40} /></td>
                  <td className="px-3 py-2">{e.country ?? "–"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}
