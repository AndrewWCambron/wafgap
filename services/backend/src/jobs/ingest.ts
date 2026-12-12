/**
 * Pure ingest logic: Cloudflare event → stored event + finding key. No I/O.
 * Deterministic code gates (CLAUDE.md rule 4): classification and route matching never
 * depend on an LLM.
 */
import { classifyAttack, extractVulnIds, matchRoute, type RouteDef } from '@wafgap/analyzer';
import { sanitizeEvent, type FirewallEventNode } from '@wafgap/cloudflare';
import type { AttackClass } from '@wafgap/shared';

/** Methods allowed by the findings.method CHECK constraint. */
export const FINDING_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'ANY'] as const;
export type FindingMethod = (typeof FINDING_METHODS)[number];

/** The event's method, or ANY when Cloudflare didn't report one we can store. */
export function findingMethod(method: string | null): FindingMethod {
  const m = method?.toUpperCase();
  return (FINDING_METHODS as readonly string[]).includes(m ?? '') ? (m as FindingMethod) : 'ANY';
}

export interface FindingKey {
  routePattern: string;
  method: FindingMethod;
  attackClass: AttackClass;
}

export const findingKeyString = (k: FindingKey) => `${k.method} ${k.routePattern} ${k.attackClass}`;

export interface PreparedEvent {
  /** The provider's request id (Cloudflare: Ray ID). */
  requestId: string;
  matchIndex: number;
  occurredAt: Date;
  action: string;
  source: string;
  ruleId: string | null;
  ruleDescription: string | null;
  attackClass: AttackClass;
  method: string | null;
  host: string | null;
  path: string;
  query: string | null;
  userAgent: string | null;
  country: string | null;
  /** Null when the path matched no known route: counted, not analyzed. */
  matchedRoute: string | null;
  /** Null exactly when matchedRoute is null. */
  finding: FindingKey | null;
  /** The validated node, with query and user agent truncated like the columns. No client IP. */
  raw: Record<string, unknown>;
}

export function prepareEvents(nodes: readonly FirewallEventNode[], routes: readonly RouteDef[]): PreparedEvent[] {
  return nodes.map((node) => {
    const e = sanitizeEvent(node);
    const attackClass = classifyAttack({ ruleDescription: e.ruleDescription, path: e.path, query: e.query });
    const route = matchRoute(e.path, e.method, [...routes]);
    return {
      ...e,
      attackClass,
      matchedRoute: route?.pattern ?? null,
      finding: route ? { routePattern: route.pattern, method: findingMethod(e.method), attackClass } : null,
      raw: { ...node, clientRequestQuery: e.query, userAgent: e.userAgent },
    };
  });
}

export interface FindingAggregate extends FindingKey {
  count: number;
  firstSeen: Date;
  lastSeen: Date;
}

/** Groups events by finding key. Events without a finding are skipped. */
export function aggregateFindings(
  events: readonly Pick<PreparedEvent, 'finding' | 'occurredAt'>[],
): Map<string, FindingAggregate> {
  const out = new Map<string, FindingAggregate>();
  for (const e of events) {
    if (!e.finding) continue;
    const key = findingKeyString(e.finding);
    const agg = out.get(key);
    if (!agg) {
      out.set(key, { ...e.finding, count: 1, firstSeen: e.occurredAt, lastSeen: e.occurredAt });
    } else {
      agg.count++;
      if (e.occurredAt < agg.firstSeen) agg.firstSeen = e.occurredAt;
      if (e.occurredAt > agg.lastSeen) agg.lastSeen = e.occurredAt;
    }
  }
  return out;
}

export interface DependencyAggregate {
  vulnId: string;
  ruleIds: string[];
  count: number;
  firstSeen: Date;
  lastSeen: Date;
}

/** Only Cloudflare managed rules name vulnerabilities; custom rule names are user free text. */
export const DEPENDENCY_SOURCES = new Set(['firewallManaged']);

/**
 * Groups events by the CVE/GHSA IDs their managed-rule description names (deterministic,
 * extractVulnIds). An event naming two IDs counts toward both.
 */
export function aggregateDependencyFindings(
  events: readonly Pick<PreparedEvent, 'source' | 'ruleId' | 'ruleDescription' | 'occurredAt'>[],
): Map<string, DependencyAggregate> {
  const out = new Map<string, DependencyAggregate>();
  for (const e of events) {
    if (!DEPENDENCY_SOURCES.has(e.source)) continue;
    for (const { id } of extractVulnIds(e.ruleDescription)) {
      let agg = out.get(id);
      if (!agg) {
        agg = { vulnId: id, ruleIds: [], count: 0, firstSeen: e.occurredAt, lastSeen: e.occurredAt };
        out.set(id, agg);
      }
      agg.count++;
      if (e.ruleId && !agg.ruleIds.includes(e.ruleId)) agg.ruleIds.push(e.ruleId);
      if (e.occurredAt < agg.firstSeen) agg.firstSeen = e.occurredAt;
      if (e.occurredAt > agg.lastSeen) agg.lastSeen = e.occurredAt;
    }
  }
  return out;
}
