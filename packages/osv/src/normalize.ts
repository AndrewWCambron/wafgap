/**
 * Pure: turn validated OSV records into the package ranges dependency exposure needs.
 */
import type { OsvVuln } from './schemas.js';

/** Range types that describe package versions. GIT ranges (commit hashes) are dropped. */
export const PACKAGE_RANGE_TYPES = new Set(['SEMVER', 'ECOSYSTEM']);

export const MAX_AFFECTED_ENTRIES = 500;
export const MAX_VERSIONS_PER_PACKAGE = 2000;
export const MAX_SUMMARY_CHARS = 300;

export type RangeEvent = { introduced: string } | { fixed: string } | { last_affected: string } | { limit: string };

export interface PackageRange {
  type: 'SEMVER' | 'ECOSYSTEM';
  events: RangeEvent[];
}

export interface AffectedPackage {
  ecosystem: string;
  name: string;
  purl: string | null;
  ranges: PackageRange[];
  /** Explicitly listed affected versions (deduped, capped). */
  versions: string[];
  versionsTruncated: boolean;
  /** The OSV records this package came from (e.g. the GHSA behind a CVE). */
  sources: string[];
}

function toEvent(e: Record<string, string | undefined>): RangeEvent | null {
  for (const k of ['introduced', 'fixed', 'last_affected', 'limit'] as const) {
    const v = e[k];
    if (v !== undefined) return { [k]: v } as RangeEvent;
  }
  return null;
}

/**
 * Merge the `affected` entries of several records (the queried one and its aliases) into one
 * entry per (ecosystem, name). Entries without a package (GIT-only) are skipped; GIT ranges are
 * dropped; identical ranges are deduped.
 */
export function collectPackages(records: OsvVuln[]): AffectedPackage[] {
  const byKey = new Map<string, AffectedPackage & { rangeKeys: Set<string>; versionSet: Set<string> }>();
  let seen = 0;
  for (const rec of records) {
    for (const a of rec.affected ?? []) {
      if (seen++ >= MAX_AFFECTED_ENTRIES) break;
      if (!a.package) continue;
      const key = `${a.package.ecosystem}\u0000${a.package.name}`;
      let pkg = byKey.get(key);
      if (!pkg) {
        pkg = {
          ecosystem: a.package.ecosystem,
          name: a.package.name,
          purl: a.package.purl ?? null,
          ranges: [],
          versions: [],
          versionsTruncated: false,
          sources: [],
          rangeKeys: new Set(),
          versionSet: new Set(),
        };
        byKey.set(key, pkg);
      }
      if (!pkg.sources.includes(rec.id)) pkg.sources.push(rec.id);
      for (const r of a.ranges ?? []) {
        if (!PACKAGE_RANGE_TYPES.has(r.type)) continue;
        const events = r.events.map(toEvent).filter((e): e is RangeEvent => e !== null);
        const rk = JSON.stringify([r.type, events]);
        if (pkg.rangeKeys.has(rk)) continue;
        pkg.rangeKeys.add(rk);
        pkg.ranges.push({ type: r.type as PackageRange['type'], events });
      }
      for (const v of a.versions ?? []) {
        if (pkg.versionSet.has(v)) continue;
        if (pkg.versionSet.size >= MAX_VERSIONS_PER_PACKAGE) {
          pkg.versionsTruncated = true;
          break;
        }
        pkg.versionSet.add(v);
      }
    }
  }
  return [...byKey.values()]
    .map(({ rangeKeys: _r, versionSet, ...p }) => ({ ...p, versions: [...versionSet] }))
    .filter((p) => p.ranges.length > 0 || p.versions.length > 0);
}

export function clipSummary(s: string | null | undefined): string | null {
  if (!s) return null;
  return s.length > MAX_SUMMARY_CHARS ? `${s.slice(0, MAX_SUMMARY_CHARS)}…` : s;
}
