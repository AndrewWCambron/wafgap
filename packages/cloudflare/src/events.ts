import { z } from 'zod';

/** Shape of one firewallEventsAdaptive node. Lenient (optional + nullable) until fields are verified. */
export const FirewallEventNodeSchema = z.object({
  datetime: z.string(),
  rayName: z.string(),
  matchIndex: z.number().int().nonnegative().optional().default(0),
  action: z.string(),
  source: z.string(),
  ruleId: z.string().nullish(),
  description: z.string().nullish(),
  clientRequestHTTPMethodName: z.string().nullish(),
  clientRequestHTTPHost: z.string().nullish(),
  clientRequestPath: z.string(),
  clientRequestQuery: z.string().nullish(),
  userAgent: z.string().nullish(),
  clientCountryName: z.string().nullish(),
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

const MAX_QUERY = 2048;
const MAX_UA = 512;

/** Truncate and normalize a node before storage or LLM use. Never adds data; only trims. */
export function sanitizeEvent(node: FirewallEventNode) {
  return {
    rayId: node.rayName,
    matchIndex: node.matchIndex ?? 0,
    occurredAt: new Date(node.datetime),
    action: node.action,
    source: node.source,
    ruleId: node.ruleId ?? null,
    ruleDescription: node.description ?? null,
    method: node.clientRequestHTTPMethodName?.toUpperCase() ?? null,
    host: node.clientRequestHTTPHost ?? null,
    path: node.clientRequestPath,
    query: node.clientRequestQuery ? node.clientRequestQuery.slice(0, MAX_QUERY) : null,
    userAgent: node.userAgent ? node.userAgent.slice(0, MAX_UA) : null,
    country: node.clientCountryName ?? null,
  };
}
export type SanitizedEvent = ReturnType<typeof sanitizeEvent>;
