import type { Metadata } from "next";
import Link from "next/link";
import { DEMO_FINDINGS } from "@/lib/demo";
import { verdictBadge } from "@/lib/verdicts";
import { Pill, Untrusted } from "../badges";
import { DemoNote, DemoSignUp } from "./parts";

export const metadata: Metadata = {
  title: "Example findings · WAFGap",
  description: "Real WAFGap findings from a deliberately vulnerable test app. No sign-up needed.",
};

/** Public: static example data only (lib/demo.ts), so there is no requireUser() and no API call. */
export default function DemoPage() {
  const exposed = DEMO_FINDINGS.filter((f) => f.verdict === "likely_exposed").length;
  return (
    <div className="space-y-8">
      <header className="space-y-3">
        <h1 className="text-2xl font-semibold tracking-tight">Example findings</h1>
        <p className="max-w-3xl text-sm text-zinc-600">
          {exposed} of these {DEMO_FINDINGS.length} endpoints look unsafe without the WAF. Open one to see why.
        </p>
        <DemoNote />
      </header>
      <div className="overflow-x-auto">
        <table className="w-full border-collapse bg-white text-sm">
          <thead>
            <tr className="border-b border-zinc-200 text-left text-zinc-500">
              <th className="px-3 py-2 font-medium">Verdict</th>
              <th className="px-3 py-2 font-medium">Route</th>
              <th className="px-3 py-2 font-medium">Attack</th>
              <th className="px-3 py-2 text-right font-medium">Test requests</th>
              <th className="px-3 py-2 font-medium">Framework</th>
            </tr>
          </thead>
          <tbody>
            {DEMO_FINDINGS.map((f) => (
              <tr key={f.slug} className="border-b border-zinc-100 align-top">
                <td className="px-3 py-2">
                  <Pill badge={verdictBadge(f.verdict)} />
                  {f.injectionSuspected && <span className="ml-2 text-xs text-red-700" title="Possible prompt injection in the attack data or code">⚠ injection?</span>}
                </td>
                <td className="px-3 py-2">
                  <Link href={`/demo/${f.slug}`} className="underline">
                    <span className="font-mono text-xs">{f.method}</span> <Untrusted value={f.routePattern} max={60} />
                  </Link>
                </td>
                <td className="px-3 py-2">{f.attackClass}</td>
                <td className="px-3 py-2 text-right tabular-nums">{f.requests.length}</td>
                <td className="px-3 py-2">{f.framework === "nextjs" ? "Next.js" : "Express"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <DemoSignUp />
    </div>
  );
}
