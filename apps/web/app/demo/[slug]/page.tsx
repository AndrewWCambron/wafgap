import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { Suspense } from "react";
import { demoFinding, requestLine } from "@/lib/demo";
import { verdictBadge } from "@/lib/verdicts";
import { Pill, Untrusted } from "../../badges";
import { Loading } from "../../components";
import { AnalysisText, InjectionWarning } from "../../finding-parts";
import { DemoNote, DemoSignUp } from "../parts";

type Props = PageProps<"/demo/[slug]">;

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const f = demoFinding((await params).slug);
  return { title: f ? `${f.method} ${f.routePattern} (example) · WAFGap` : "Example not found · WAFGap" };
}

/** Public: static example data only (lib/demo.ts), so there is no requireUser() and no API call. */
export default function DemoFindingPage(props: Props) {
  return (
    <Suspense fallback={<Loading />}>
      <Body params={props.params} />
    </Suspense>
  );
}

async function Body({ params }: { params: Props["params"] }) {
  const f = demoFinding((await params).slug);
  if (!f) notFound();
  return (
    <div className="space-y-8">
      <header className="space-y-2">
        <p className="text-sm text-zinc-500">
          <Link href="/demo" className="hover:underline">Example findings</Link> /
        </p>
        <h1 className="flex flex-wrap items-center gap-3 text-xl font-semibold tracking-tight">
          <span className="font-mono">{f.method}</span>
          <span className="break-all font-mono">{f.routePattern}</span>
          <span className="text-base font-normal text-zinc-500">{f.attackClass}</span>
        </h1>
        <div className="flex flex-wrap items-center gap-3 text-sm">
          <Pill badge={verdictBadge(f.verdict)} />
          <span className="text-zinc-600">{f.confidence} confidence</span>
          <span className="text-zinc-600">
            <strong className="tabular-nums">{f.requests.length}</strong> test {f.requests.length === 1 ? "request" : "requests"}
          </span>
        </div>
      </header>
      <DemoNote />
      {f.injectionSuspected && <InjectionWarning />}

      <section className="max-w-3xl space-y-3">
        <h2 className="text-lg font-semibold">Analysis</h2>
        <AnalysisText reasoning={f.reasoning} suggestedFix={f.suggestedFix} />
        <p className="text-xs text-zinc-500">{f.model} · prompt {f.promptVersion}</p>
      </section>

      <section className="max-w-3xl space-y-3">
        <h2 className="text-lg font-semibold">Evidence</h2>
        <ul className="space-y-2 text-sm">
          {f.codeRefs.map((r) => (
            <li key={`${r.file}:${r.startLine}:${r.endLine}`}>
              <span className="font-mono text-xs">{r.file}:{r.startLine}{r.endLine > r.startLine ? `-${r.endLine}` : ""}</span>
              <span className="text-zinc-600"> {r.note}</span>
            </li>
          ))}
        </ul>
        <p className="text-xs text-zinc-500">In your own project, these link to the lines on GitHub.</p>
      </section>

      <section className="space-y-3">
        <h2 className="text-lg font-semibold">Attack requests</h2>
        <ul className="max-w-3xl divide-y divide-zinc-100 rounded border border-zinc-200 bg-white text-sm">
          {f.requests.map((r) => (
            <li key={requestLine(r)} className="px-4 py-3">
              <span className="font-mono text-xs">{r.method}</span> <Untrusted value={requestLine(r)} max={300} />
            </li>
          ))}
        </ul>
      </section>
      <DemoSignUp />
    </div>
  );
}
