/** Verdict and status display. Pure: tested in test/verdicts.test.ts. Colour always comes with a text label. */
import type { VerdictValue } from "@wafgap/shared";

export interface Badge {
  label: string;
  className: string;
}

const VERDICTS: Record<VerdictValue, Badge> = {
  likely_exposed: { label: "Likely exposed", className: "bg-red-100 text-red-800 ring-red-200" },
  unclear: { label: "Unclear", className: "bg-amber-100 text-amber-800 ring-amber-200" },
  likely_handled: { label: "Likely handled", className: "bg-green-100 text-green-800 ring-green-200" },
  not_applicable: { label: "Not applicable", className: "bg-zinc-100 text-zinc-700 ring-zinc-200" },
};

const NOT_ANALYZED: Badge = { label: "Not analyzed yet", className: "bg-white text-zinc-500 ring-zinc-200" };

export function verdictBadge(verdict: VerdictValue | null): Badge {
  return verdict ? VERDICTS[verdict] : NOT_ANALYZED;
}

export const STATUS_LABELS = { open: "Open", fixed: "Fixed", false_positive: "False positive", ignored: "Ignored" } as const;

const EXPOSURE: Record<string, Badge> = {
  exposed: { label: "Exposed: upgrade", className: "bg-red-100 text-red-800 ring-red-200" },
  not_exposed: { label: "Not exposed", className: "bg-green-100 text-green-800 ring-green-200" },
  not_in_osv: { label: "No package advisory", className: "bg-zinc-100 text-zinc-700 ring-zinc-200" },
  no_npm_packages: { label: "Not an npm package", className: "bg-zinc-100 text-zinc-700 ring-zinc-200" },
  no_lockfile: { label: "No lockfile found", className: "bg-amber-100 text-amber-800 ring-amber-200" },
  error: { label: "Check failed", className: "bg-amber-100 text-amber-800 ring-amber-200" },
};

export function exposureBadge(exposure: string | null): Badge {
  return (exposure && EXPOSURE[exposure]) || { label: "Not checked yet", className: "bg-white text-zinc-500 ring-zinc-200" };
}

/**
 * Why a finding has no analysis, in plain words (M7). The backend's analysis_note codes:
 * cap_reached (over the per-project findings limit; stored with verdict 'unclear' so counts stay
 * visible), route_not_in_repo, handler_not_found. Null when the finding has a real analysis.
 */
export const CAP_REACHED = "cap_reached";
const NOTES: Record<string, Badge & { reason: string }> = {
  [CAP_REACHED]: {
    label: "Over findings limit",
    className: "bg-white text-zinc-500 ring-zinc-200",
    reason: "Not analyzed: this project reached its findings limit. Blocked requests are still counted.",
  },
  route_not_in_repo: {
    label: "No route in repo",
    className: "bg-white text-zinc-500 ring-zinc-200",
    reason: "Not analyzed: no matching route was found in the repository.",
  },
  handler_not_found: {
    label: "Handler not found",
    className: "bg-white text-zinc-500 ring-zinc-200",
    reason: "Not analyzed: the route was found, but its handler code couldn't be located in the repository.",
  },
};

/** Matches CODE_TRUNCATED in @wafgap/analyzer: a real verdict, but the model didn't see all of the code. */
export const CODE_TRUNCATED = "code_truncated";

interface AnalysisState {
  verdict: VerdictValue | null;
  analysisNote: string | null;
}

export const isAnalyzed = (f: AnalysisState) => f.verdict !== null && f.analysisNote !== CAP_REACHED;

/** The list badge: the verdict, or why there is none. */
export function findingBadge(f: AnalysisState): Badge {
  if (isAnalyzed(f)) return verdictBadge(f.verdict);
  const note = f.analysisNote ? NOTES[f.analysisNote] : undefined;
  if (note) return { label: note.label, className: note.className };
  return f.analysisNote ? { label: "Not analyzed", className: NOT_ANALYZED.className } : NOT_ANALYZED;
}

/** "5 h" / "40 min" / "under a minute" until `resetsAt`. */
export function timeUntil(resetsAt: string, now: Date): string {
  const min = Math.ceil((Date.parse(resetsAt) - now.getTime()) / 60_000);
  if (min <= 1) return "under a minute";
  if (min < 60) return `${min} min`;
  return `${Math.round(min / 60)} h`;
}

/**
 * The sentence for an unanalyzed finding, or null when it has an analysis. `usage` (optional)
 * says whether an analysis could run now; without it a waiting finding is just "waiting".
 */
export function notAnalyzedReason(f: AnalysisState, usage: { analysisAvailable: boolean; resetsAt: string } | null, now: Date): string | null {
  if (isAnalyzed(f)) return null;
  if (f.analysisNote) return NOTES[f.analysisNote]?.reason ?? "Not analyzed.";
  if (usage && !usage.analysisAvailable) return `Waiting: today's analysis limit is used up. Resumes after 00:00 UTC (in ${timeUntil(usage.resetsAt, now)}).`;
  return "Waiting for analysis: it runs after the next scan.";
}

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/** The plain-language lines under the usage meters. Never mentions the service-wide numbers. */
export function usageNotes(u: {
  analyses: { used: number; limit: number };
  analysisAvailable: boolean;
  findings: { limit: number; overLimit: number; noRouteInRepo: number; waiting: number };
}): string[] {
  const out: string[] = [];
  const { findings: f } = u;
  if (f.waiting > 0) {
    if (u.analyses.used >= u.analyses.limit) out.push(`${plural(f.waiting, "finding is", "findings are")} waiting: this project's analyses for today are used up. They resume after 00:00 UTC.`);
    else if (!u.analysisAvailable) out.push(`${plural(f.waiting, "finding is", "findings are")} waiting for analysis capacity. They resume after 00:00 UTC at the latest.`);
    else out.push(`${plural(f.waiting, "finding is", "findings are")} waiting for analysis after the next scan.`);
  }
  if (f.overLimit > 0)
    out.push(`${plural(f.overLimit, "finding is", "findings are")} over the limit of ${f.limit} and won't be analyzed. Their blocked requests are still counted.`);
  if (f.noRouteInRepo > 0) out.push(`${plural(f.noRouteInRepo, "finding has", "findings have")} no matching route in the repository.`);
  return out;
}
