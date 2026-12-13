import { z } from 'zod';
import { fetchWithRetry, type RetryOptions } from '@wafgap/shared';
import {
  FirewallEventNodeSchema,
  GraphQLEnvelopeSchema,
  ZoneSettingsSchema,
  filterEventsByHostnames,
  type FirewallEventNode,
  type ZoneSettings,
} from './events.js';
import { FIREWALL_EVENTS_QUERY, ZONE_SETTINGS_QUERY, firewallEventsVariables } from './queries.js';

export const CLOUDFLARE_GRAPHQL_ENDPOINT = 'https://api.cloudflare.com/client/v4/graphql';

/**
 * Cloudflare's analytics pipeline lags behind real time. Polling up to "now" and saving "now" as
 * the cursor would skip events that arrive late, so by default we stop this far before now.
 */
export const DEFAULT_INGEST_LAG_MS = 5 * 60 * 1000;

/** Margin inside notOlderThan, so a request that leaves a little later isn't rejected as too old. */
const NOT_OLDER_THAN_MARGIN_MS = 5 * 60 * 1000;

const MAX_UPSTREAM_TEXT = 500;

export type CloudflareErrorKind = 'http' | 'network' | 'graphql' | 'schema' | 'zone';

/**
 * Typed upstream error. Carries the HTTP status and (truncated, redacted) upstream text only:
 * never request headers or the token. The backend maps it to UpstreamError.
 */
export class CloudflareApiError extends Error {
  override readonly name = 'CloudflareApiError';
  constructor(
    readonly kind: CloudflareErrorKind,
    message: string,
    readonly status?: number,
    /** For kind 'zone': why the zone can't be read. */
    readonly reason?: 'zone_not_found' | 'analytics_disabled',
  ) {
    super(message);
  }
}

export interface CloudflareClientOptions {
  /** API token with Zone → Analytics → Read. Kept in a closure, never on the returned object. */
  token: string;
  fetch?: typeof fetch;
  endpoint?: string;
  retry?: RetryOptions;
  now?: () => Date;
  onWarning?: (message: string, meta?: Record<string, unknown>) => void;
}

export interface FirewallEventsPage {
  /** Validated nodes for the project's hostnames, deduped across page boundaries. */
  events: FirewallEventNode[];
  /** Off-host (or host-less) events removed by the post-fetch hostname check. */
  dropped: number;
  /**
   * Resume point: everything before it has been yielded. Save it as projects.last_event_at and
   * pass it back as `since`. Events exactly at the cursor may be yielded again; the DB unique
   * constraint (project_id, request_id, match_index) drops them.
   */
  cursor: Date;
}

export interface FetchFirewallEventsParams {
  zoneTag: string;
  since: Date;
  /** Defaults to now - DEFAULT_INGEST_LAG_MS. */
  until?: Date;
  hostnames: readonly string[];
  settings: ZoneSettings;
  /** Defaults to settings.maxPageSize; never above it. */
  pageSize?: number;
}

const SettingsDataSchema = z.object({
  viewer: z.object({
    zones: z.array(z.object({ settings: z.object({ firewallEventsAdaptive: z.unknown() }) })),
  }),
});

const EventsDataSchema = z.object({
  viewer: z.object({
    zones: z.array(z.object({ firewallEventsAdaptive: z.array(z.unknown()) })),
  }),
});

const eventKey = (n: FirewallEventNode) => `${n.rayName}:${n.matchIndex}`;

export function createCloudflareClient(options: CloudflareClientOptions) {
  const { token } = options;
  const doFetch = options.fetch ?? fetch;
  const endpoint = options.endpoint ?? CLOUDFLARE_GRAPHQL_ENDPOINT;
  const now = options.now ?? (() => new Date());
  const warn = options.onWarning ?? (() => {});

  /** Upstream text is untrusted and could in theory echo the token: truncate and redact. */
  const clean = (text: string) =>
    (token ? text.split(token).join('[REDACTED]') : text).slice(0, MAX_UPSTREAM_TEXT);

  async function gql(query: string, variables: Record<string, unknown>): Promise<unknown> {
    let res: Response;
    try {
      res = await fetchWithRetry(
        () =>
          doFetch(endpoint, {
            method: 'POST',
            headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
            body: JSON.stringify({ query, variables }),
          }),
        options.retry,
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new CloudflareApiError('network', `Cloudflare request failed: ${clean(msg)}`);
    }

    if (!res.ok) {
      const body = await res.text().catch(() => '');
      throw new CloudflareApiError('http', `Cloudflare HTTP ${res.status}: ${clean(body)}`, res.status);
    }

    let json: unknown;
    try {
      json = await res.json();
    } catch {
      throw new CloudflareApiError('schema', 'Cloudflare returned a non-JSON body', res.status);
    }
    const envelope = GraphQLEnvelopeSchema.safeParse(json);
    if (!envelope.success) {
      throw new CloudflareApiError('schema', 'Cloudflare response is not a GraphQL envelope', res.status);
    }
    // HTTP 200 with errors[] is normal for GraphQL: always check it. Not retried.
    if (envelope.data.errors?.length) {
      const messages = envelope.data.errors.map((e) => e.message).join(' | ');
      throw new CloudflareApiError('graphql', `Cloudflare GraphQL error: ${clean(messages)}`, res.status);
    }
    return envelope.data.data;
  }

  async function fetchZoneSettings(zoneTag: string): Promise<ZoneSettings> {
    const data = SettingsDataSchema.safeParse(await gql(ZONE_SETTINGS_QUERY, { zoneTag }));
    if (!data.success) throw new CloudflareApiError('schema', 'Unexpected zone settings shape');
    const zone = data.data.viewer.zones[0];
    if (!zone) throw new CloudflareApiError('zone', 'Zone not found, or the token cannot read it', undefined, 'zone_not_found');
    const raw = zone.settings.firewallEventsAdaptive;
    if (raw && typeof raw === 'object' && (raw as { enabled?: unknown }).enabled === false) {
      throw new CloudflareApiError('zone', 'firewallEventsAdaptive is not enabled for this zone', undefined, 'analytics_disabled');
    }
    const settings = ZoneSettingsSchema.safeParse(raw);
    if (!settings.success) {
      const paths = settings.error.issues.map((i) => i.path.join('.')).join(', ');
      throw new CloudflareApiError('schema', `Unexpected zone settings fields: ${paths}`);
    }
    return settings.data;
  }

  async function queryEventsPage(vars: ReturnType<typeof firewallEventsVariables>) {
    const data = EventsDataSchema.safeParse(await gql(FIREWALL_EVENTS_QUERY, vars));
    if (!data.success) throw new CloudflareApiError('schema', 'Unexpected firewall events shape');
    const zone = data.data.viewer.zones[0];
    if (!zone) throw new CloudflareApiError('zone', 'Zone not found, or the token cannot read it');
    return zone.firewallEventsAdaptive.map((raw, i) => {
      const node = FirewallEventNodeSchema.safeParse(raw);
      if (!node.success) {
        // Fail loudly: a field changed upstream. Report paths only, not values (attack data).
        const paths = node.error.issues.map((x) => x.path.join('.')).join(', ');
        throw new CloudflareApiError('schema', `Invalid firewall event at index ${i}: ${paths}`);
      }
      return node.data;
    });
  }

  /**
   * Streams blocked events for the project's hostnames, oldest first, one page per yield.
   * Windows are at most settings.maxDuration long; inside a window, pages advance on the last
   * row's datetime. The consumer may stop between pages (time budget) and save `cursor`.
   */
  async function* fetchFirewallEvents(params: FetchFirewallEventsParams): AsyncGenerator<FirewallEventsPage> {
    const { zoneTag, hostnames, settings } = params;
    if (hostnames.length === 0) throw new Error('fetchFirewallEvents: hostnames must not be empty');

    const nowMs = now().getTime();
    const endMs = (params.until ?? new Date(nowMs - DEFAULT_INGEST_LAG_MS)).getTime();
    const oldestMs = nowMs - settings.notOlderThan * 1000 + NOT_OLDER_THAN_MARGIN_MS;
    let cursorMs = params.since.getTime();
    if (cursorMs < oldestMs) {
      warn('since is older than the zone keeps events; starting at the oldest available time', {
        requestedSince: params.since.toISOString(),
        startingAt: new Date(oldestMs).toISOString(),
      });
      cursorMs = oldestMs;
    }
    const limit = Math.min(params.pageSize ?? settings.maxPageSize, settings.maxPageSize);
    const windowMs = settings.maxDuration * 1000;

    // Keys of events at exactly the cursor time, already yielded: the next request re-fetches them.
    let seenAtCursor = new Set<string>();

    while (cursorMs < endMs) {
      const windowEndMs = Math.min(endMs, cursorMs + windowMs);
      const nodes = await queryEventsPage(
        firewallEventsVariables({
          zoneTag,
          since: new Date(cursorMs),
          until: new Date(windowEndMs),
          limit,
          hostnames,
        }),
      );

      const fresh = nodes.filter((n) => !seenAtCursor.has(eventKey(n)));
      let nextMs: number;
      if (nodes.length >= limit) {
        const lastMs = Date.parse(nodes[nodes.length - 1]!.datetime);
        if (lastMs <= cursorMs) {
          // A whole page shares the cursor's timestamp: we can't page past it. Skip ahead 1 s.
          warn('a full page of firewall events shares one timestamp; skipping 1 second', {
            at: new Date(cursorMs).toISOString(),
            pageSize: limit,
          });
          nextMs = cursorMs + 1000;
        } else {
          nextMs = lastMs;
        }
      } else {
        nextMs = windowEndMs;
      }

      // nextMs > cursorMs always, so only events at nextMs can come back in the next request.
      seenAtCursor = new Set(nodes.filter((n) => Date.parse(n.datetime) === nextMs).map(eventKey));

      const { kept, dropped } = filterEventsByHostnames(fresh, hostnames);
      cursorMs = nextMs;
      yield { events: kept, dropped, cursor: new Date(cursorMs) };
    }
  }

  return { fetchZoneSettings, fetchFirewallEvents };
}

export type CloudflareClient = ReturnType<typeof createCloudflareClient>;
