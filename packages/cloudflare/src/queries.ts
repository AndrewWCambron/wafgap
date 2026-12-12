/**
 * Cloudflare GraphQL Analytics API queries.
 * Endpoint: POST https://api.cloudflare.com/client/v4/graphql
 * Auth:     Authorization: Bearer <token with Zone → Analytics → Read>
 *
 * FIELD VERIFICATION STATUS: all confirmed by introspection on 2026-12-12
 * (`pnpm --filter @wafgap/backend cf:introspect`, services/backend/src/cli/cf-introspect.ts).
 *   ZoneFirewallEventsAdaptive: every field in FIREWALL_EVENTS_QUERY exists. All are NON-NULL:
 *     datetime: Time!, matchIndex: uint16!, clientAsn: string! (not a number),
 *     rayName, action, source, ruleId, description, clientRequestHTTPMethodName,
 *     clientRequestHTTPHost, clientRequestPath, clientRequestQuery, userAgent,
 *     clientCountryName: string!. Absent values come back as "" (sanitizeEvent maps "" → null).
 *     Also available, unused: rulesetId, originatorRayName, clientRefererHost, clientASNDescription.
 *     Lowercase-camel aliases exist (clientRequestHttpHost, clientRequestHttpMethodName); we use the
 *     HTTP spelling everywhere.
 *   ZoneFirewallEventsAdaptiveFilter_InputObject: datetime_geq / datetime_leq (Time), action_in,
 *     source_in, clientRequestHTTPHost_in ([string!]). `_in` is an exact match; there is
 *     clientRequestHTTPHost_ilike but no case-insensitive `_in`, hence the post-fetch host check.
 *   Zone settings (firewallEventsAdaptive): enabled, maxDuration, maxNumberOfFields, maxPageSize,
 *     notOlderThan. Free plan on the test zone: maxDuration 2592000 s (30 d), maxPageSize 10000,
 *     notOlderThan 2678400 s (31 d), maxNumberOfFields 40.
 *   The live FIREWALL_EVENTS_QUERY with the host + source filters returns no errors[].
 *   Re-run the script if Cloudflare changes the schema.
 *
 * We deliberately do NOT request clientIP. We don't want to store it.
 */

/** Per-zone limits. Read this before polling; limits vary by plan. */
export const ZONE_SETTINGS_QUERY = /* GraphQL */ `
  query ZoneSettings($zoneTag: string!) {
    viewer {
      zones(filter: { zoneTag: $zoneTag }) {
        settings {
          firewallEventsAdaptive {
            enabled
            maxDuration
            maxNumberOfFields
            maxPageSize
            notOlderThan
          }
        }
      }
    }
  }
`;

/**
 * One page of firewall events, oldest first, so we can advance a cursor.
 *
 * Pagination strategy (the API has no opaque cursors):
 *   - Order by datetime_ASC, limit = maxPageSize.
 *   - Next page: datetime_geq = last row's datetime. Rows with an identical timestamp get
 *     re-fetched and dropped by the DB unique constraint (project_id, request_id, match_index).
 *   - If a whole page shares one timestamp, the loop would never advance. In that case
 *     advance datetime_geq by 1 second and log a warning.
 *   - Each request's [datetime_geq, datetime_leq] window must be <= maxDuration seconds,
 *     and datetime_geq must be within notOlderThan seconds of now.
 */
export const FIREWALL_EVENTS_QUERY = /* GraphQL */ `
  query FirewallEvents($zoneTag: string!, $filter: ZoneFirewallEventsAdaptiveFilter_InputObject!, $limit: uint64!) {
    viewer {
      zones(filter: { zoneTag: $zoneTag }) {
        firewallEventsAdaptive(filter: $filter, limit: $limit, orderBy: [datetime_ASC]) {
          datetime
          rayName
          matchIndex
          action
          source
          ruleId
          description
          clientRequestHTTPMethodName
          clientRequestHTTPHost
          clientRequestPath
          clientRequestQuery
          userAgent
          clientCountryName
          clientAsn
        }
      }
    }
  }
`;

/**
 * Only these actions mean the WAF stopped or challenged something.
 * 'log' events are informational; keep them out of findings for v1.
 */
export const BLOCKING_ACTIONS = [
  'block',
  'challenge',
  'jschallenge',
  'managed_challenge',
  'challenge_failed',
  'jschallenge_failed',
  'managed_challenge_failed',
  'connection_close',
] as const;

/**
 * Event sources WAFGap ingests: Cloudflare Managed Rules and the user's WAF custom rules
 * (for firewallCustom, `description` is the user's rule name). See ARCHITECTURE → Event sources.
 */
export const FIREWALL_SOURCES = ['firewallManaged', 'firewallCustom'] as const;

export function firewallEventsVariables(params: {
  zoneTag: string;
  since: Date;
  until: Date;
  limit: number;
  /** The project's hostnames (lowercase). Must be non-empty: a zone covers every subdomain. */
  hostnames: readonly string[];
}) {
  if (params.hostnames.length === 0) {
    throw new Error('firewallEventsVariables: hostnames must not be empty');
  }
  return {
    zoneTag: params.zoneTag,
    limit: params.limit,
    filter: {
      datetime_geq: params.since.toISOString(),
      datetime_leq: params.until.toISOString(),
      action_in: [...BLOCKING_ACTIONS],
      source_in: [...FIREWALL_SOURCES],
      clientRequestHTTPHost_in: [...params.hostnames],
    },
  };
}
