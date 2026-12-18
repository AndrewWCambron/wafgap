import type { ProjectCoverage } from "@wafgap/shared";
import { coverageNotice } from "@/lib/coverage";
import { REPO_URL } from "../../landing/sections";

/** M8: shown on the project page when route discovery found nothing WAFGap can analyze. */
export function CoverageNotice({ coverage, repo }: { coverage: ProjectCoverage; repo: string }) {
  const notice = coverageNotice(coverage, repo);
  if (!notice) return null;
  return (
    <div role="status" className="max-w-3xl space-y-2 rounded border border-amber-300 bg-amber-50 p-4 text-sm text-amber-950">
      <p className="font-medium">{notice.title}</p>
      {notice.lines.map((l) => (
        <p key={l}>{l}</p>
      ))}
      <p>
        <a href={`${REPO_URL}/issues`} className="underline" target="_blank" rel="noreferrer">
          Ask for your framework on GitHub
        </a>
        , so we know what to support next.
      </p>
    </div>
  );
}
