/**
 * Pure: installed versions × OSV package ranges → exposures. Implements the OSV range evaluation
 * (https://ossf.github.io/osv-schema/#evaluation): events sorted by version, `introduced` turns
 * affected on, `fixed` (v >= fixed) and `last_affected` (v > last) turn it off; `limit` caps it.
 * Only the npm ecosystem is compared (our lockfiles are npm). Non-semver versions never match.
 */
import type { InstalledPackage } from './lockfiles.js';
import { compareSemVer, parseVersion, type SemVer } from './semver.js';

/** Structural copy of @wafgap/osv's AffectedPackage, so the analyzer stays free of I/O packages. */
export interface AffectedPackageLike {
  ecosystem: string;
  name: string;
  ranges: Array<{ type: string; events: Array<Record<string, string>> }>;
  versions: string[];
}

export interface Exposure {
  name: string;
  installedVersion: string;
  lockfile: string;
  locations: string[];
  /** Smallest fixed version above the installed one in the matching range; null = no fix known. */
  fixedIn: string | null;
}

type Ev = { kind: 'introduced' | 'fixed' | 'last_affected' | 'limit'; v: SemVer | 'zero'; raw: string };

function toEvents(events: Array<Record<string, string>>): Ev[] | null {
  const out: Ev[] = [];
  for (const e of events) {
    const kind = (['introduced', 'fixed', 'last_affected', 'limit'] as const).find((k) => typeof e[k] === 'string');
    if (!kind) return null;
    const raw = e[kind]!;
    if (kind === 'introduced' && raw === '0') {
      out.push({ kind, v: 'zero', raw });
      continue;
    }
    const v = parseVersion(raw);
    if (!v) return null; // can't evaluate this range
    out.push({ kind, v, raw });
  }
  return out;
}

function cmp(a: SemVer | 'zero', b: SemVer | 'zero'): number {
  if (a === 'zero') return b === 'zero' ? 0 : -1;
  if (b === 'zero') return 1;
  return compareSemVer(a, b);
}

/** Is `v` inside this range? If so, also the fixed version that ends it (if any). */
export function evaluateRange(v: SemVer, events: Array<Record<string, string>>): { affected: boolean; fixedIn: string | null } {
  const evs = toEvents(events);
  if (!evs) return { affected: false, fixedIn: null };
  const limits = evs.filter((e) => e.kind === 'limit');
  if (limits.some((l) => cmp(v, l.v) >= 0)) return { affected: false, fixedIn: null };
  const sorted = evs.filter((e) => e.kind !== 'limit').sort((a, b) => cmp(a.v, b.v));
  let affected = false;
  for (const e of sorted) {
    if (e.kind === 'introduced' && cmp(v, e.v) >= 0) affected = true;
    else if (e.kind === 'fixed' && cmp(v, e.v) >= 0) affected = false;
    else if (e.kind === 'last_affected' && cmp(v, e.v) > 0) affected = false;
  }
  if (!affected) return { affected, fixedIn: null };
  const next = sorted.find((e) => e.kind === 'fixed' && cmp(e.v, v) > 0);
  return { affected, fixedIn: next ? next.raw : null };
}

export function isAffected(version: string, pkg: Pick<AffectedPackageLike, 'ranges' | 'versions'>): { affected: boolean; fixedIn: string | null } {
  const v = parseVersion(version);
  let affected = pkg.versions.includes(version);
  let fixedIn: SemVer | null = null;
  let fixedRaw: string | null = null;
  if (v) {
    for (const r of pkg.ranges) {
      if (r.type !== 'SEMVER' && r.type !== 'ECOSYSTEM') continue;
      const res = evaluateRange(v, r.events);
      if (!res.affected) continue;
      affected = true;
      const f = res.fixedIn ? parseVersion(res.fixedIn) : null;
      if (f && (!fixedIn || compareSemVer(f, fixedIn) < 0)) {
        fixedIn = f;
        fixedRaw = res.fixedIn;
      }
    }
  }
  return { affected, fixedIn: affected ? fixedRaw : null };
}

export function findExposures(installed: InstalledPackage[], affected: AffectedPackageLike[]): Exposure[] {
  const npm = new Map<string, AffectedPackageLike[]>();
  for (const a of affected) {
    if (a.ecosystem !== 'npm') continue;
    npm.set(a.name, [...(npm.get(a.name) ?? []), a]);
  }
  const out: Exposure[] = [];
  for (const p of installed) {
    const candidates = npm.get(p.name);
    if (!candidates) continue;
    let hit = false;
    let fixedIn: string | null = null;
    for (const a of candidates) {
      const r = isAffected(p.version, a);
      if (!r.affected) continue;
      hit = true;
      if (r.fixedIn && (!fixedIn || compareSemVer(parseVersion(r.fixedIn)!, parseVersion(fixedIn)!) < 0)) fixedIn = r.fixedIn;
    }
    if (hit) out.push({ name: p.name, installedVersion: p.version, lockfile: p.lockfile, locations: p.locations, fixedIn });
  }
  return out;
}
