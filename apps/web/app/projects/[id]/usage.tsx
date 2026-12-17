import type { ProjectUsage } from "@wafgap/shared";
import { timeUntil, usageNotes } from "@/lib/verdicts";

/** "Usage today" (M7): this project's limits. Server component; the numbers come from GET .../usage. */
export function UsageCard({ usage, now }: { usage: ProjectUsage; now: Date }) {
  const { analyses, findings } = usage;
  return (
    <div className="max-w-3xl space-y-4 rounded border border-zinc-200 bg-white p-4 text-sm">
      <Meter
        label="LLM analyses today"
        used={analyses.used}
        limit={analyses.limit}
        detail={`Resets at 00:00 UTC, in ${timeUntil(usage.resetsAt, now)}.`}
      />
      <Meter label="Findings" used={findings.count} limit={findings.limit} detail="One finding per route, method and attack type." />
      {usageNotes(usage).map((n) => (
        <p key={n} className="text-zinc-600">
          {n}
        </p>
      ))}
    </div>
  );
}

function Meter({ label, used, limit, detail }: { label: string; used: number; limit: number; detail: string }) {
  const pct = limit > 0 ? Math.min(100, Math.round((used / limit) * 100)) : 100;
  const full = used >= limit;
  return (
    <div className="space-y-1">
      <div className="flex justify-between">
        <span className="font-medium text-zinc-900">{label}</span>
        <span className="tabular-nums">
          {used} of {limit}
          {full && <span className="ml-2 text-amber-800">limit reached</span>}
        </span>
      </div>
      <div className="h-2 rounded bg-zinc-100" role="presentation">
        <div className={`h-2 rounded ${full ? "bg-amber-500" : "bg-zinc-700"}`} style={{ width: `${pct}%` }} />
      </div>
      <p className="text-xs text-zinc-500">{detail}</p>
    </div>
  );
}
