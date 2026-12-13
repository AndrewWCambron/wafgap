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
