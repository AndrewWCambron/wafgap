/**
 * Pure: one dependency-exposure check result from an OSV lookup and the repo's parsed lockfiles.
 * Deterministic (no LLM). Maps onto dependency_findings.exposure / exposures / check_note.
 */
import type { LockfileResult } from './lockfiles.js';
import { findExposures, type AffectedPackageLike, type Exposure } from './match.js';

export type ExposureState = 'exposed' | 'not_exposed' | 'not_in_osv' | 'no_npm_packages' | 'no_lockfile' | 'error';

/** Structural copy of @wafgap/osv's VulnPackages (the analyzer stays free of I/O packages). */
export interface VulnLookupLike {
  found: boolean;
  advisoryIds: string[];
  summary: string | null;
  packages: AffectedPackageLike[];
}

export interface DependencyCheck {
  exposure: ExposureState;
  exposures: Exposure[];
  advisoryIds: string[];
  summary: string | null;
  note: string | null;
}

export const MAX_CHECK_NOTE_CHARS = 1000;
export const MAX_STORED_EXPOSURES = 50;

function clipNote(parts: string[]): string | null {
  const text = parts.filter(Boolean).join('; ');
  if (!text) return null;
  return text.length > MAX_CHECK_NOTE_CHARS ? `${text.slice(0, MAX_CHECK_NOTE_CHARS - 1)}…` : text;
}

/**
 * Order matters: an OSV error or a missing record decides first (nothing to compare), then
 * whether the advisory names any npm package, then whether the repo has lockfiles at all.
 * `osvError` is an error kind (e.g. 'network'), never upstream text.
 */
export function summarizeDependencyCheck(
  osv: VulnLookupLike | { error: string },
  lockfiles: readonly LockfileResult[],
): DependencyCheck {
  const warnings = lockfiles.flatMap((l) => l.warnings);
  if ('error' in osv) {
    return { exposure: 'error', exposures: [], advisoryIds: [], summary: null, note: clipNote([`osv:${osv.error}`]) };
  }
  const base = { advisoryIds: osv.advisoryIds, summary: osv.summary };
  if (!osv.found) return { ...base, exposure: 'not_in_osv', exposures: [], note: null };
  if (!osv.packages.some((p) => p.ecosystem === 'npm')) {
    return { ...base, exposure: 'no_npm_packages', exposures: [], note: null };
  }
  const installed = lockfiles.flatMap((l) => l.packages);
  if (installed.length === 0) {
    return { ...base, exposure: 'no_lockfile', exposures: [], note: clipNote(warnings) };
  }
  const exposures = findExposures(installed, osv.packages);
  const capped = exposures.slice(0, MAX_STORED_EXPOSURES);
  const extra = exposures.length > capped.length ? [`${exposures.length - capped.length} more exposures not stored`] : [];
  return {
    ...base,
    exposure: exposures.length > 0 ? 'exposed' : 'not_exposed',
    exposures: capped,
    note: clipNote([...extra, ...warnings]),
  };
}
