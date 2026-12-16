/**
 * GitHub Issue text for a finding (M6). Pure: no I/O.
 *
 * THREAT_MODEL T8: the route, the LLM's reasoning, fix and notes are untrusted (attackers shape
 * events, repo authors shape code, the LLM can be steered). Untrusted text only ever appears
 * inside fenced code blocks whose fence is longer than any backtick run in it, so it can't
 * mention people, reference issues, render links, images or HTML, or close the block. Everything
 * outside the blocks is our own fixed text, enum labels, numbers, dates and URLs built from
 * validated parts.
 */
import type { CodeRef } from '@wafgap/shared';
import { encodeSegments, isCommitSha, isRepoFullName, isSafeRepoPath } from '../github/paths.js';

export const ISSUE_LABEL = { name: 'wafgap', color: 'b60205', description: 'Opened by WAFGap: an endpoint that only looks safe because the WAF blocks attacks' };

/** GitHub refuses bodies over 65 536 characters; stay well under. */
export const MAX_ISSUE_BODY = 60_000;
const MAX_BLOCK_CHARS = 8_000;
const MAX_TITLE_ROUTE_CHARS = 120;
const MAX_CODE_REFS = 10;

/** First line of every WAFGap issue body. Only a body that STARTS with it counts (see hasMarker). */
export function issueMarker(findingId: string): string {
  return `<!-- wafgap:finding:${findingId} -->`;
}

/**
 * Untrusted text inside our own body can contain another finding's marker, so the marker only
 * counts at the very start, where we put it and nothing else can.
 */
export function hasMarker(body: string, findingId: string): boolean {
  return body.startsWith(`${issueMarker(findingId)}\n`) || body === issueMarker(findingId);
}

export const ATTACK_CLASS_LABELS: Record<string, string> = {
  sqli: 'SQL injection',
  xss: 'cross-site scripting (XSS)',
  path_traversal: 'path traversal',
  command_injection: 'command injection',
  ssrf: 'server-side request forgery (SSRF)',
  file_inclusion: 'file inclusion',
  xxe: 'XML external entities (XXE)',
  ssti: 'server-side template injection',
  deserialization: 'unsafe deserialization',
  auth_bypass: 'authentication bypass',
  scanner_probe: 'scanner probes',
  other: 'other attacks',
};
export const VERDICT_LABELS: Record<string, string> = {
  likely_exposed: 'likely exposed',
  likely_handled: 'likely handled',
  unclear: 'unclear',
  not_applicable: 'not applicable',
};

// C0/C1 controls, DEL, bidi overrides/isolates and zero-width characters.
const UNSAFE_CHARS = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f​-‏‪-‮⁠-⁩﻿]/g;

function clean(text: string, max: number): string {
  const t = text.replace(/\r\n?/g, '\n').replace(UNSAFE_CHARS, '');
  return t.length > max ? `${t.slice(0, max)}\n… (truncated)` : t;
}

/** A fenced block GitHub renders as plain text, whatever `text` contains. */
export function codeBlock(text: string, max = MAX_BLOCK_CHARS): string {
  const t = clean(text, max);
  const longest = Math.max(0, ...[...t.matchAll(/`+/g)].map((m) => m[0].length));
  const fence = '`'.repeat(Math.max(3, longest + 1));
  return `${fence}text\n${t}\n${fence}`;
}

export interface IssueFinding {
  id: string;
  projectId: string;
  routePattern: string;
  method: string;
  attackClass: string;
  verdict: string | null;
  confidence: string | null;
  reasoning: string | null;
  suggestedFix: string | null;
  codeRefs: CodeRef[];
  eventCount: number;
  firstSeen: Date;
  lastSeen: Date;
  analyzedCommitSha: string | null;
  injectionSuspected: boolean;
}

export interface IssueContext {
  repo: string;
  /** Dashboard origin (https://app.wafgap.com); null: no link. */
  appUrl: string | null;
}

/** Plain title: GitHub renders no markdown in titles. Our words + the method + a trimmed route. */
export function issueTitle(f: Pick<IssueFinding, 'method' | 'routePattern' | 'attackClass'>): string {
  // Titles render no markdown, but keep only path characters: no @mentions or #refs in the title.
  const route = clean(f.routePattern, 10_000).replace(/[^A-Za-z0-9/:_.*?()+{}[\]~$!,;=&'|-]/g, '?');
  const shortRoute = route.length > MAX_TITLE_ROUTE_CHARS ? `${route.slice(0, MAX_TITLE_ROUTE_CHARS)}…` : route;
  return `WAFGap: ${f.method} ${shortRoute} may be exposed to ${ATTACK_CLASS_LABELS[f.attackClass] ?? 'attacks'}`;
}

function blobUrl(repo: string, sha: string, ref: CodeRef): string | null {
  if (!isSafeRepoPath(ref.file)) return null;
  const start = Math.max(1, Math.trunc(ref.startLine));
  const end = Math.max(start, Math.trunc(ref.endLine));
  return `https://github.com/${repo}/blob/${sha}/${encodeSegments(ref.file)}#L${start}-L${end}`;
}

export function issueBody(f: IssueFinding, ctx: IssueContext): string {
  const repoOk = isRepoFullName(ctx.repo);
  const sha = f.analyzedCommitSha && isCommitSha(f.analyzedCommitSha) ? f.analyzedCommitSha : null;
  const parts: string[] = [issueMarker(f.id)];

  parts.push(
    "**WAFGap** saw Cloudflare's WAF block attacks against this endpoint, and an analysis of the code suggests the endpoint itself doesn't defend against them. If the WAF misses one (a bypass, a rule change, traffic that doesn't go through Cloudflare), the attack would reach code that looks vulnerable.",
  );
  parts.push('**Endpoint**', codeBlock(`${f.method} ${f.routePattern}`, 2_000));

  const verdict = f.verdict ? VERDICT_LABELS[f.verdict] ?? 'unknown' : 'not analyzed yet';
  const facts = [
    `- **Attack class:** ${ATTACK_CLASS_LABELS[f.attackClass] ?? 'other attacks'}`,
    `- **Verdict:** ${verdict}${f.confidence && ['low', 'medium', 'high'].includes(f.confidence) ? ` (confidence: ${f.confidence})` : ''}`,
    `- **Blocked requests:** ${Math.max(0, Math.trunc(f.eventCount))} (first ${f.firstSeen.toISOString()}, last ${f.lastSeen.toISOString()})`,
  ];
  if (sha && repoOk) facts.push(`- **Analyzed commit:** [\`${sha.slice(0, 12)}\`](https://github.com/${ctx.repo}/commit/${sha})`);
  if (f.injectionSuspected) facts.push('- **Note:** the attack data or code looked like an attempt to steer the analysis. Read the reasoning with care.');
  parts.push(facts.join('\n'));

  if (f.reasoning) parts.push('### Why (from the analysis; it can be wrong)', codeBlock(f.reasoning));
  if (f.suggestedFix) parts.push('### Suggested fix', codeBlock(f.suggestedFix));

  const refs = f.codeRefs.slice(0, MAX_CODE_REFS);
  if (refs.length > 0) {
    const lines = refs.map((r, i) => `${i + 1}. ${r.file}:${r.startLine}-${r.endLine}${r.note ? `  ${r.note.replace(/\s+/g, ' ')}` : ''}`);
    parts.push('### Code', codeBlock(lines.join('\n')));
    if (sha && repoOk) {
      const links = refs.map((r, i) => {
        const url = blobUrl(ctx.repo, sha, r);
        return url ? `[${i + 1}](${url})` : null;
      });
      const shown = links.filter((l): l is string => l !== null);
      if (shown.length > 0) parts.push(`Open in GitHub: ${shown.join(' · ')}`);
    }
  }

  const footer = [
    '---',
    "This issue is managed by WAFGap. It's updated when the code is re-analyzed and closed when the finding is triaged in the dashboard (fixed, false positive or ignored) or no longer looks exposed. Closing it here doesn't change the finding.",
  ];
  if (ctx.appUrl) footer.push(`[Open the finding in WAFGap](${ctx.appUrl}/projects/${f.projectId}/findings/${f.id})`);
  parts.push(footer.join('\n\n'));

  const body = parts.join('\n\n');
  return body.length > MAX_ISSUE_BODY ? `${body.slice(0, MAX_ISSUE_BODY)}\n\n… (truncated)` : body;
}

/** Comments posted when the issue changes state. Fixed text only. */
export const ISSUE_COMMENTS = {
  fixed: 'Marked **fixed** in WAFGap. Closing.',
  false_positive: 'Marked a **false positive** in WAFGap. Closing.',
  ignored: 'Marked **ignored** in WAFGap. Closing.',
  noLongerExposed: (verdict: string | null) =>
    `A re-analysis of the current code says **${verdict ? VERDICT_LABELS[verdict] ?? 'unknown' : 'not analyzed'}**. Closing; WAFGap reopens it if a later analysis finds the endpoint exposed again.`,
  reopened: 'This endpoint looks **exposed** again. Reopening.',
} as const;
