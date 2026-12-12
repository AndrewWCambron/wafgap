/**
 * Cloudflare GraphQL Analytics API queries.
 * Endpoint: POST https://api.cloudflare.com/client/v4/graphql
 * Auth:     Authorization: Bearer <token with Zone → Analytics → Read>
 *
 * FIELD VERIFICATION STATUS
 *   Confirmed from Cloudflare's "Querying Firewall Events" tutorial:
 *     action, clientAsn, clientCountryName, clientRequestPath, clientRequestQuery,
 *     datetime, source, userAgent; filter datetime_geq / datetime_leq; orderBy datetime_*.
 *   NOT yet confirmed. Check via introspection before M1 is done:
 *     rayName, matchIndex, ruleId, description, clientRequestHTTPMethodName, clientRequestHTTPHost
 *   Introspection query to run (GraphiQL or curl):
 *     { __type(name: "ZoneFirewallEventsAdaptive") { fields { name type { name kind } } } }
 *   If a field name differs, update it here AND in FirewallEventNodeSchema (events.ts).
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
 *     re-fetched and dropped by the DB unique constraint (project_id, ray_id, match_index).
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

export function firewallEventsVariables(params: {
  zoneTag: string;
  since: Date;
  until: Date;
  limit: number;
}) {
  return {
    zoneTag: params.zoneTag,
    limit: params.limit,
    filter: {
      datetime_geq: params.since.toISOString(),
      datetime_leq: params.until.toISOString(),
      action_in: [...BLOCKING_ACTIONS],
    },
  };
}
