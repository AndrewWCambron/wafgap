import type { ProjectCoverage } from "@wafgap/shared";

/** The supported frameworks, as the notice names them. Keep in step with discoverRoutes. */
export const SUPPORTED_FRAMEWORKS = "Express and Next.js";

export interface CoverageNotice {
  title: string;
  lines: string[];
}

function list(names: string[]): string {
  if (names.length <= 1) return names.join("");
  return `${names.slice(0, -1).join(", ")} and ${names.at(-1)}`;
}

const plural = (n: number, one: string, many: string) => `${n.toLocaleString("en-US")} ${n === 1 ? one : many}`;

/**
 * The "WAFGap can't analyze this repo" notice (M8, DECISIONS #57), or null. Shown only when the
 * last route discovery found no routes: unmatched blocked requests alone are normal (scanners
 * probe paths the app doesn't have), so they never trigger it.
 */
export function coverageNotice(c: ProjectCoverage, repo: string): CoverageNotice | null {
  const d = c.discovery;
  if (!d || d.routes.express + d.routes.nextjs > 0) return null;

  const unsupported = d.detected.filter((f) => !f.supported).map((f) => f.name);
  const supported = d.detected.filter((f) => f.supported).map((f) => f.name);
  const lines: string[] = [];
  if (unsupported.length) {
    lines.push(`It looks like ${list(unsupported)}. WAFGap supports ${SUPPORTED_FRAMEWORKS} today.`);
  } else if (supported.length) {
    lines.push(
      `It looks like ${list(supported)}, but no routes were found. WAFGap reads routes from the code without running it, so routes registered with computed paths, or Next.js apps with pages but no route handlers, have nothing to match.`,
    );
  } else {
    lines.push(`WAFGap supports ${SUPPORTED_FRAMEWORKS} apps, and couldn't tell which framework this repository uses.`);
  }
  const { unmatched } = c.blockedRequests;
  if (unmatched > 0) {
    lines.push(`${plural(unmatched, "blocked request", "blocked requests")} in the last ${c.windowDays} days matched no route, so ${unmatched === 1 ? "it wasn't" : "they weren't"} analyzed. They're still listed under Blocked requests.`);
  }
  return { title: `No routes WAFGap can analyze in ${repo}`, lines };
}
