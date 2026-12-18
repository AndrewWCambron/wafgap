/**
 * Deterministic route matching: maps a concrete request path to a route pattern
 * discovered in the user's repo (Express-style: /users/:id, /files/*).
 */

import type { RouteFramework } from '@wafgap/shared';

export type { RouteFramework };

export interface RouteDef {
  method: string; // 'GET' | 'POST' | ... | 'ALL'
  pattern: string; // '/api/users/:id'
  file: string; // 'src/routes/users.ts'
  line: number; // line where the route is registered
  /** Which discoverer found it. Absent means Express (routes built before DECISIONS #56). */
  framework?: RouteFramework;
}

type Segment = { kind: 'static'; value: string } | { kind: 'param' } | { kind: 'wildcard' };

function splitPath(p: string): string[] {
  return p.split('?')[0]!.split('/').filter(Boolean);
}

function parsePattern(pattern: string): Segment[] {
  return splitPath(pattern).map((seg) => {
    if (seg === '*') return { kind: 'wildcard' };
    if (seg.startsWith(':')) return { kind: 'param' };
    return { kind: 'static', value: seg.toLowerCase() };
  });
}

/** Higher = more specific. Static segments beat params, params beat wildcards. */
function specificity(segs: Segment[]): number {
  return segs.reduce((acc, s) => acc + (s.kind === 'static' ? 100 : s.kind === 'param' ? 10 : 1), 0);
}

function matches(segs: Segment[], pathSegs: string[]): boolean {
  for (let i = 0; i < segs.length; i++) {
    const s = segs[i]!;
    if (s.kind === 'wildcard') return pathSegs.length >= i; // '*' swallows the rest (including nothing)
    const p = pathSegs[i];
    if (p === undefined) return false;
    if (s.kind === 'static' && s.value !== p.toLowerCase()) return false;
  }
  return segs.length === pathSegs.length;
}

/**
 * Returns the most specific route whose method and pattern match, or null.
 * `method` may be null when Cloudflare didn't report it; then any method matches.
 */
export function matchRoute(path: string, method: string | null, routes: RouteDef[]): RouteDef | null {
  let decoded = path;
  try {
    decoded = decodeURI(path);
  } catch {
    /* keep raw */
  }
  const pathSegs = splitPath(decoded);
  let best: { route: RouteDef; score: number } | null = null;

  for (const route of routes) {
    const m = route.method.toUpperCase();
    if (method && m !== 'ALL' && m !== method.toUpperCase()) continue;
    const segs = parsePattern(route.pattern);
    if (!matches(segs, pathSegs)) continue;
    const score = specificity(segs) + (m === 'ALL' ? 0 : 1);
    if (!best || score > best.score) best = { route, score };
  }
  return best?.route ?? null;
}
