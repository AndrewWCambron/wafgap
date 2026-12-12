/**
 * Dev-only (M2.5): which packages in a repo's lockfiles are affected by the given CVE/GHSA IDs?
 * Reads lockfiles from a local checkout, looks the IDs up on OSV.dev (free, sends only the IDs),
 * and prints the exposed packages with the version that fixes them.
 *
 *   pnpm --filter @wafgap/backend dev:deps -- --repo /abs/path CVE-2025-43864 [GHSA-... ...]
 */
import { parseArgs } from 'node:util';
import { findExposures, parseLockfile, type InstalledPackage } from '@wafgap/analyzer';
import { createOsvClient } from '@wafgap/osv';
import { readRepoLockfiles } from './read-repo.js';

const { values, positionals } = parseArgs({
  args: process.argv.slice(2).filter((a) => a !== '--'),
  options: { repo: { type: 'string' } },
  allowPositionals: true,
});
if (!values.repo || positionals.length === 0) {
  console.error('Usage: dev:deps -- --repo <abs path> <CVE or GHSA id> [...]');
  process.exit(2);
}

const { files, skipped } = await readRepoLockfiles(values.repo);
for (const s of skipped) console.log(`skipped (too large): ${s}`);
if (files.length === 0) {
  console.log('No lockfiles found (package-lock.json, pnpm-lock.yaml, yarn.lock).');
  process.exit(0);
}
const installed: InstalledPackage[] = [];
for (const f of files) {
  const r = parseLockfile(f.path, f.content);
  console.log(`${f.path}: ${r.kind ?? '?'}, ${r.packages.length} packages`);
  for (const w of r.warnings) console.log(`  warning: ${w}`);
  installed.push(...r.packages);
}

const osv = createOsvClient();
let failed = false;
for (const id of positionals) {
  try {
    const v = await osv.getVulnPackages(id);
    if (!v.found) {
      console.log(`\n${id}: not in OSV: no dependency exposure`);
      continue;
    }
    const exposures = findExposures(installed, v.packages);
    const npmNames = v.packages.filter((p) => p.ecosystem === 'npm').map((p) => p.name);
    console.log(`\n${id}: ${v.summary ?? ''}`);
    if (npmNames.length === 0) console.log('  affects no npm packages');
    else if (exposures.length === 0) console.log(`  not exposed (checked ${npmNames.join(', ')})`);
    for (const e of exposures) {
      const fix = e.fixedIn ? `upgrade to ${e.fixedIn}` : 'no fixed version known';
      console.log(`  EXPOSED ${e.name}@${e.installedVersion} in ${e.lockfile}: ${fix}`);
      console.log(`    at ${e.locations.slice(0, 3).join('; ')}${e.locations.length > 3 ? ' …' : ''}`);
    }
  } catch (err) {
    failed = true;
    const e = err as { name?: string; kind?: string; message?: string };
    console.log(`\n${id}: ${e.name ?? 'Error'} (${e.kind ?? '?'}): ${e.message}`);
  }
}
process.exit(failed ? 1 : 0);
