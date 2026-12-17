/**
 * The weekly digest email (M7): one email per user, covering all their projects. Pure.
 *
 * Content: fixed text, numbers, enum labels, dates, our own ids, plus two kinds of user-controlled
 * text: project names (typed by the user) and route patterns (from their repository). Those are
 * cleaned (control characters removed, length capped) and HTML-escaped; they never become links
 * or headers. No attack data (paths, query strings, user agents), no code, no LLM text.
 */
import { ATTACK_CLASS_LABELS } from '../notify/issue.js';
import { isoDay, isQuietWeek, type DigestStats } from '../notify/digest.js';

const DAY_MS = 24 * 3600 * 1000;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const EMAIL_TOP = 5;

export interface EmailProject {
  id: string;
  name: string;
  stats: DigestStats;
}

export interface DigestEmail {
  subject: string;
  text: string;
  html: string;
  headers: Array<{ Name: string; Value: string }>;
}

export interface EmailLinks {
  appUrl: string;
  /** Page with an "Unsubscribe" button (GET must not unsubscribe: mail scanners open links). */
  unsubscribePage: string;
  /** RFC 8058 one-click endpoint (POST), for the List-Unsubscribe header. */
  oneClick: string;
}

/** Nothing to report for any project: no email. */
export const isQuietEmail = (projects: readonly EmailProject[]) => projects.every((p) => isQuietWeek(p.stats));

/** One line of untrusted text: no control characters, no line breaks, capped. */
export function clean(s: string, max = 200): string {
  // eslint-disable-next-line no-control-regex
  const flat = s.replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069]/g, ' ').replace(/\s+/g, ' ').trim();
  return flat.length > max ? `${flat.slice(0, max - 1)}…` : flat;
}

export function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);
}

const n = (v: number) => Math.max(0, Math.trunc(v)).toLocaleString('en-US');
const plural = (v: number, one: string, many: string) => `${n(v)} ${v === 1 ? one : many}`;
const method = (m: string) => (/^[A-Z]{1,10}$/.test(m) ? m : 'ANY');

interface Row {
  label: string;
  value: string;
}

function projectSummary(p: EmailProject) {
  const s = p.stats;
  const newTotal = Object.values(s.newFindings).reduce((a, b) => a + b, 0);
  const rows: Row[] = [
    { label: 'Blocked requests', value: n(s.blockedRequests) },
    { label: 'New findings', value: n(newTotal) },
    { label: 'Open and likely exposed', value: n(s.exposedOpen) },
  ];
  if (s.failedPolls > 0) rows.push({ label: 'Failed polls', value: n(s.failedPolls) });
  const top = s.topExposed.slice(0, EMAIL_TOP).map((f) => ({
    route: `${method(f.method)} ${clean(f.routePattern)}`,
    detail: `${ATTACK_CLASS_LABELS[f.attackClass] ?? 'other attacks'}, ${plural(f.eventCount, 'blocked request', 'blocked requests')}`,
  }));
  return { name: clean(p.name, 100) || 'Untitled project', rows, top, more: Math.max(0, s.exposedOpen - top.length) };
}

export function digestEmail(projects: readonly EmailProject[], week: { start: Date; end: Date }, links: EmailLinks): DigestEmail {
  const lastDay = new Date(week.end.getTime() - DAY_MS);
  const range = `${isoDay(week.start)} to ${isoDay(lastDay)}`;
  const active = projects.filter((p) => !isQuietWeek(p.stats) && UUID.test(p.id));
  const quiet = projects.length - active.length;
  const exposed = active.reduce((a, p) => a + p.stats.exposedOpen, 0);
  const subject = exposed > 0 ? `WAFGap weekly digest: ${plural(exposed, 'endpoint', 'endpoints')} likely exposed` : 'WAFGap weekly digest';
  const summaries = active.map((p) => ({ id: p.id, ...projectSummary(p) }));
  const projectUrl = (id: string) => `${links.appUrl}/projects/${id}`;

  const intro = `Your week of ${range} (UTC). "Likely exposed" means an endpoint the WAF blocked attacks on, whose code doesn't look like it would have handled them on its own.`;
  const quietLine = quiet > 0 ? `${plural(quiet, 'other project', 'other projects')} had no activity.` : null;
  const footer = 'You get this weekly email because you have a WAFGap account.';

  const text = [
    `WAFGap weekly digest`,
    '',
    intro,
    ...summaries.flatMap((p) => [
      '',
      `== ${p.name} ==`,
      ...p.rows.map((r) => `${r.label}: ${r.value}`),
      ...(p.top.length ? ['', 'Likely exposed, by blocked requests:', ...p.top.map((t, i) => `${i + 1}. ${t.route} (${t.detail})`)] : []),
      ...(p.more > 0 ? [`...and ${n(p.more)} more.`] : []),
      `Open: ${projectUrl(p.id)}`,
    ]),
    ...(quietLine ? ['', quietLine] : []),
    '',
    '--',
    footer,
    `Unsubscribe: ${links.unsubscribePage}`,
    `Or turn it off in your account settings: ${links.appUrl}/account`,
  ].join('\n');

  const e = escapeHtml;
  const html = `<!doctype html>
<html><body style="margin:0;padding:24px;background:#fafafa;font-family:-apple-system,Segoe UI,Helvetica,Arial,sans-serif;color:#27272a;font-size:14px;line-height:1.5">
<div style="max-width:600px;margin:0 auto">
<h1 style="font-size:20px;margin:0 0 8px">WAFGap weekly digest</h1>
<p style="margin:0 0 16px;color:#52525b">${e(intro)}</p>
${summaries
  .map(
    (p) => `<div style="background:#fff;border:1px solid #e4e4e7;border-radius:6px;padding:16px;margin:0 0 16px">
<h2 style="font-size:16px;margin:0 0 8px">${e(p.name)}</h2>
<table role="presentation" style="border-collapse:collapse;font-size:14px">${p.rows.map((r) => `<tr><td style="padding:2px 16px 2px 0;color:#71717a">${e(r.label)}</td><td style="padding:2px 0"><strong>${e(r.value)}</strong></td></tr>`).join('')}</table>
${
  p.top.length
    ? `<p style="margin:12px 0 4px"><strong>Likely exposed, by blocked requests:</strong></p><ol style="margin:0;padding-left:20px">${p.top.map((t) => `<li><code style="font-size:13px">${e(t.route)}</code> <span style="color:#71717a">(${e(t.detail)})</span></li>`).join('')}</ol>`
    : ''
}${p.more > 0 ? `<p style="margin:4px 0 0;color:#71717a">…and ${e(n(p.more))} more.</p>` : ''}
<p style="margin:12px 0 0"><a href="${e(projectUrl(p.id))}" style="color:#18181b">Open in WAFGap</a></p>
</div>`,
  )
  .join('\n')}
${quietLine ? `<p style="color:#71717a">${e(quietLine)}</p>` : ''}
<p style="margin:24px 0 0;font-size:12px;color:#71717a">${e(footer)} <a href="${e(links.unsubscribePage)}" style="color:#71717a">Unsubscribe</a> or turn it off in your <a href="${e(`${links.appUrl}/account`)}" style="color:#71717a">account settings</a>.</p>
</div>
</body></html>`;

  return {
    subject,
    text,
    html,
    headers: [
      { Name: 'List-Unsubscribe', Value: `<${links.oneClick}>` },
      { Name: 'List-Unsubscribe-Post', Value: 'List-Unsubscribe=One-Click' },
    ],
  };
}
