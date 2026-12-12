import { z } from 'zod';

/**
 * Shape of one firewallEventsAdaptive node. Field names and types confirmed by introspection
 * (see queries.ts). Cloudflare marks every field non-null and returns "" when a value is absent;
 * we still accept null defensively. `source` stays a free string: we filter on FIREWALL_SOURCES
 * in the query, and a new Cloudflare source must not make a whole page fail validation.
 */
const str = z.string().nullish();
export const FirewallEventNodeSchema = z.object({
  datetime: z.string(),
  rayName: z.string().min(1),
  matchIndex: z.number().int().nonnegative().optional().default(0),
  action: z.string(),
  source: z.string(),
  ruleId: str,
  description: str,
  clientRequestHTTPMethodName: str,
  clientRequestHTTPHost: str,
  clientRequestPath: z.string(),
  clientRequestQuery: str,
  userAgent: str,
  clientCountryName: str,
  clientAsn: z.union([z.string(), z.number()]).nullish(),
});
export type FirewallEventNode = z.infer<typeof FirewallEventNodeSchema>;

export const ZoneSettingsSchema = z.object({
  enabled: z.boolean(),
  maxDuration: z.number().int().positive(), // seconds per query window
  maxNumberOfFields: z.number().int().positive(),
  maxPageSize: z.number().int().positive(),
  notOlderThan: z.number().int().positive(), // seconds of history available
});
export type ZoneSettings = z.infer<typeof ZoneSettingsSchema>;

/** Standard GraphQL envelope. Cloudflare can return HTTP 200 with errors[] populated: always check. */
export const GraphQLEnvelopeSchema = z.object({
  data: z.unknown().nullable(),
  errors: z
    .array(z.object({ message: z.string(), path: z.array(z.union([z.string(), z.number()])).nullish() }))
    .nullish(),
});

/** "" and null both mean "absent" in Cloudflare responses. */
function orNull(v: string | null | undefined): string | null {
  return v ? v : null;
}

/** Lowercase and strip one trailing dot: "Test.WAFGap.com." → "test.wafgap.com". */
export function normalizeHost(host: string): string {
  return host.trim().toLowerCase().replace(/\.$/, '');
}

/**
 * Defense in depth for hostname scoping. The query already filters with clientRequestHTTPHost_in,
 * but a zone covers every subdomain, and an event from another host would be matched against the
 * wrong repo's routes. Keep only events whose host is one of the project's hostnames
 * (case-insensitive). Events without a host are dropped: fail closed.
 */
export function filterEventsByHostnames<T extends { clientRequestHTTPHost?: string | null }>(
  nodes: readonly T[],
  hostnames: readonly string[],
): { kept: T[]; dropped: number } {
  const allowed = new Set(hostnames.map(normalizeHost));
  const kept = nodes.filter(
    (n) => !!n.clientRequestHTTPHost && allowed.has(normalizeHost(n.clientRequestHTTPHost)),
  );
  return { kept, dropped: nodes.length - kept.length };
}

const MAX_QUERY = 2048;
const MAX_UA = 512;

/** Truncate and normalize a node before storage or LLM use. Never adds data; only trims. */
export function sanitizeEvent(node: FirewallEventNode) {
  return {
    requestId: node.rayName,
    matchIndex: node.matchIndex ?? 0,
    occurredAt: new Date(node.datetime),
    action: node.action,
    source: node.source,
    ruleId: orNull(node.ruleId),
    ruleDescription: orNull(node.description),
    method: orNull(node.clientRequestHTTPMethodName)?.toUpperCase() ?? null,
    host: node.clientRequestHTTPHost ? normalizeHost(node.clientRequestHTTPHost) : null,
    path: node.clientRequestPath,
    query: node.clientRequestQuery ? node.clientRequestQuery.slice(0, MAX_QUERY) : null,
    userAgent: node.userAgent ? node.userAgent.slice(0, MAX_UA) : null,
    country: orNull(node.clientCountryName),
  };
}
export type SanitizedEvent = ReturnType<typeof sanitizeEvent>;
