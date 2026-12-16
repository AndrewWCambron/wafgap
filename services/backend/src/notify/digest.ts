/**
 * The weekly digest (M6): one issue per project, one comment per week. Pure.
 *
 * Everything here is fixed text, numbers, enum labels, dates and issue numbers from our own DB.
 * The only untrusted text is route patterns: they go inside ONE fenced code block (codeBlock),
 * so they can't mention people, reference issues or render links (THREAT_MODEL T8).
 */
import { ATTACK_CLASS_LABELS, codeBlock, VERDICT_LABELS } from './issue.js';

const DAY_MS = 24 * 3600 * 1000;
export const DIGEST_TOP = 10;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The Monday 00:00 UTC that starts the week containing `at`. */
export function mondayOf(at: Date): Date {
  const d = new Date(Date.UTC(at.getUTCFullYear(), at.getUTCMonth(), at.getUTCDate()));
  const back = (d.getUTCDay() + 6) % 7; // Mon → 0 … Sun → 6
  return new Date(d.getTime() - back * DAY_MS);
}

/** The last complete week before `now`: [start, end), Monday to Monday, UTC. */
export function lastFullWeek(now: Date): { start: Date; end: Date } {
  const end = mondayOf(now);
  return { start: new Date(end.getTime() - 7 * DAY_MS), end };
}

/** YYYY-MM-DD (UTC). */
export const isoDay = (d: Date) => d.toISOString().slice(0, 10);

export function digestMarker(projectId: string): string {
  return `<!-- wafgap:digest:${projectId} -->`;
}
export function hasDigestMarker(body: string, projectId: string): boolean {
  return body.startsWith(`${digestMarker(projectId)}\n`) || body === digestMarker(projectId);
}

export const DIGEST_TITLE = 'WAFGap weekly digest';

export function digestIssueBody(projectId: string, appUrl: string | null): string {
  const link = appUrl && UUID.test(projectId) ? `\n\nDashboard: ${appUrl}/projects/${projectId}` : '';
  return [
    digestMarker(projectId),
    'WAFGap posts a summary here every Monday: blocked attacks, new findings, and the endpoints that look exposed and are only protected by the WAF.',
    `To get it by email, click **Subscribe** on this issue (or watch the repository with "All Activity"), and check that GitHub sends you notifications by email. Turn the digest off with "GitHub issues" in the project settings.${link}`,
  ].join('\n\n');
}

export interface DigestStats {
  blockedRequests: number;
  newFindings: Record<string, number>; // verdict (or 'pending') → count
  statusTotals: Record<string, number>; // status → count
  analysesRun: number;
  failedPolls: number;
  exposedOpen: number;
  topExposed: Array<{ method: string; routePattern: string; attackClass: string; eventCount: number; githubIssueNumber: number | null }>;
}

/** Nothing worth a comment: no blocked requests, no new findings, nothing open and exposed. */
export function isQuietWeek(s: DigestStats): boolean {
  return s.blockedRequests === 0 && Object.values(s.newFindings).every((n) => n === 0) && s.exposedOpen === 0;
}

const n = (v: number) => String(Math.max(0, Math.trunc(v)));
const STATUS_ORDER = ['open', 'fixed', 'false_positive', 'ignored'] as const;
const STATUS_LABELS: Record<string, string> = { open: 'open', fixed: 'fixed', false_positive: 'false positive', ignored: 'ignored' };
const VERDICT_ORDER = ['likely_exposed', 'unclear', 'likely_handled', 'not_applicable', 'pending'] as const;

export function digestComment(s: DigestStats, week: { start: Date; end: Date }, ctx: { projectId: string; appUrl: string | null }): string {
  const lastDay = new Date(week.end.getTime() - DAY_MS);
  const newTotal = Object.values(s.newFindings).reduce((a, b) => a + b, 0);
  const newParts = VERDICT_ORDER.filter((v) => (s.newFindings[v] ?? 0) > 0).map((v) => `${n(s.newFindings[v]!)} ${v === 'pending' ? 'not analyzed yet' : VERDICT_LABELS[v]}`);
  const lines = [
    `### Week of ${isoDay(week.start)} to ${isoDay(lastDay)} (UTC)`,
    '',
    `- **Blocked requests:** ${n(s.blockedRequests)}`,
    `- **New findings:** ${n(newTotal)}${newParts.length ? ` (${newParts.join(', ')})` : ''}`,
    `- **Open and likely exposed now:** ${n(s.exposedOpen)}`,
    `- **All findings by status:** ${STATUS_ORDER.map((k) => `${n(s.statusTotals[k] ?? 0)} ${STATUS_LABELS[k]}`).join(', ')}`,
    `- **Analyses run:** ${n(s.analysesRun)}${s.failedPolls > 0 ? `; **failed polls:** ${n(s.failedPolls)}` : ''}`,
  ];
  if (s.topExposed.length > 0) {
    const top = s.topExposed.slice(0, DIGEST_TOP);
    const width = String(top.length).length;
    const rows = top.map((f, i) => {
      const method = /^[A-Z]{1,10}$/.test(f.method) ? f.method : 'ANY';
      const cls = ATTACK_CLASS_LABELS[f.attackClass] ?? 'other attacks';
      return `${String(i + 1).padStart(width)}. ${method} ${f.routePattern.replace(/\s+/g, ' ')}  (${cls}, ${n(f.eventCount)} blocked)`;
    });
    lines.push('', `**Likely exposed, open, by blocked requests${s.exposedOpen > top.length ? ` (top ${top.length} of ${n(s.exposedOpen)})` : ''}:**`, '', codeBlock(rows.join('\n'), 4000));
    const issues = top.map((f, i) => (f.githubIssueNumber !== null && Number.isSafeInteger(f.githubIssueNumber) && f.githubIssueNumber > 0 ? `${i + 1}: #${f.githubIssueNumber}` : null)).filter(Boolean);
    if (issues.length) lines.push('', `Issues: ${issues.join(', ')}`);
  }
  if (ctx.appUrl && UUID.test(ctx.projectId)) lines.push('', `[Open the project in WAFGap](${ctx.appUrl}/projects/${ctx.projectId})`);
  return lines.join('\n');
}
