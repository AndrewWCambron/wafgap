/**
 * Slack incoming webhooks (M6). The message builder is pure; the sender does one POST.
 *
 * THREAT_MODEL T7: the webhook URL is a credential (anyone holding it can post to the channel).
 * It is checked against SLACK_WEBHOOK_RE again before use, never logged and never put in an
 * error: errors carry a fixed operation name and the status only. Redirects are refused.
 *
 * The route pattern is the only untrusted text in a message. Slack's escaping (& < >) is applied
 * so it can't form control sequences such as <!channel>, <@U123> or <https://evil|link>.
 */
import { fetchWithRetry, SLACK_WEBHOOK_RE, type RetryOptions } from '@wafgap/shared';
import { ATTACK_CLASS_LABELS } from './issue.js';

const TIMEOUT_MS = 10_000;
const MAX_ROUTE_CHARS = 200;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Slack's documented escaping for text it parses: & < > only. */
export function slackEscape(text: string): string {
  return text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

// Controls, bidi overrides/isolates, zero-width characters.
const UNSAFE_CHARS = /[\u0000-\u001f\u007f-\u009f​-‏‪-‮⁠-⁩﻿]/g;

export interface SlackFinding {
  id: string;
  projectId: string;
  routePattern: string;
  method: string;
  attackClass: string;
  confidence: string | null;
  eventCount: number;
}

export interface SlackMessage {
  text: string;
  unfurl_links: false;
  unfurl_media: false;
}

/** `appUrl` and `issueUrl` must come from validated parts (config origin, isRepoFullName). */
export function slackMessage(f: SlackFinding, ctx: { appUrl: string | null; issueUrl: string | null }): SlackMessage {
  let route = f.routePattern.replace(UNSAFE_CHARS, ' ').replace(/`/g, "'");
  if (route.length > MAX_ROUTE_CHARS) route = `${route.slice(0, MAX_ROUTE_CHARS)}…`;
  const method = /^[A-Z]{1,10}$/.test(f.method) ? f.method : 'ANY';
  const confidence = f.confidence && ['low', 'medium', 'high'].includes(f.confidence) ? ` (confidence: ${f.confidence})` : '';
  const count = Math.max(0, Math.trunc(f.eventCount));
  const links: string[] = [];
  if (ctx.appUrl && UUID.test(f.projectId) && UUID.test(f.id)) links.push(`<${ctx.appUrl}/projects/${f.projectId}/findings/${f.id}|Open in WAFGap>`);
  if (ctx.issueUrl) links.push(`<${ctx.issueUrl}|GitHub issue>`);
  const text = [
    `:rotating_light: *WAFGap:* \`${method} ${slackEscape(route)}\` looks exposed to ${ATTACK_CLASS_LABELS[f.attackClass] ?? 'attacks'}${confidence}.`,
    `${count} blocked request${count === 1 ? '' : 's'} so far: Cloudflare's WAF is the only thing stopping them.`,
    links.join(' · '),
  ]
    .filter(Boolean)
    .join('\n');
  return { text, unfurl_links: false, unfurl_media: false };
}

/** Never contains the webhook URL. */
export class SlackError extends Error {
  override readonly name = 'SlackError';
  constructor(readonly kind: 'invalid_url' | 'network' | 'http', readonly status?: number) {
    super(`slack webhook: ${kind}${status ? ` ${status}` : ''}`);
  }
}

export type SlackPostResult = { ok: true } | { ok: false; status: number };
export type SlackPoster = (webhookUrl: string, message: SlackMessage) => Promise<SlackPostResult>;

/**
 * One POST. 2xx → ok. Other 4xx (revoked webhook, archived channel…) → { ok: false } so the job
 * doesn't retry a permanent failure. 429/5xx after retries and network errors → SlackError
 * (the job fails and SQS retries it).
 */
export function createSlackPoster(options: { fetch?: typeof fetch; retry?: RetryOptions } = {}): SlackPoster {
  const doFetch = options.fetch ?? fetch;
  return async (webhookUrl, message) => {
    if (!SLACK_WEBHOOK_RE.test(webhookUrl)) throw new SlackError('invalid_url');
    let res: Response;
    try {
      res = await fetchWithRetry(
        () =>
          doFetch(webhookUrl, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify(message),
            redirect: 'error',
            signal: AbortSignal.timeout(TIMEOUT_MS),
          }),
        options.retry,
      );
    } catch {
      throw new SlackError('network');
    }
    await res.body?.cancel().catch(() => {});
    if (res.ok) return { ok: true };
    if (res.status === 429 || res.status >= 500) throw new SlackError('http', res.status);
    return { ok: false, status: res.status };
  };
}
