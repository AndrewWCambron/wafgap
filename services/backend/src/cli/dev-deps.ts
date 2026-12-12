/**
 * Dev-only (M2.5): which packages in a repo's lockfiles are affected by the given CVE/GHSA IDs?
 * Reads lockfiles from a local checkout, looks the IDs up on OSV.dev (free, sends only the IDs),
 * and prints the exposed packages with the version that fixes them.
 *
 *   pnpm --filter @wafgap/backend dev:deps -- --repo /abs/path CVE-2025-43864 [GHSA-... ...]
 *   pnpm --filter @wafgap/backend dev:deps -- --repo /abs/path --project <id>
 *
 * With --project, checks that project's dependency findings that need it (never checked, stale,
 * or another commit) and saves the results to the LOCAL database (refuses any other).
 */
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { findExposures, parseLockfile, summarizeDependencyCheck, type InstalledPackage } from '@wafgap/analyzer';
import { createOsvClient, OsvApiError } from '@wafgap/osv';
import { loadConfig } from '../config.js';
import { createDb } from '../db/client.js';
import { listDependencyFindingsToCheck, recordDependencyCheck } from '../db/dependencyFindings.js';
import { isLocalDatabaseUrl } from './dev-project.js';
import { readRepoLockfiles } from './read-repo.js';

const { values, positionals } = parseArgs({
  args: process.argv.slice(2).filter((a) => a !== '--'),
  options: { repo: { type: 'string' }, project: { type: 'string' } },
  allowPositionals: true,
});
if (!values.repo || (positionals.length === 0) === !values.project) {
  console.error('Usage: dev:deps -- --repo <abs path> (<CVE or GHSA id> [...] | --project <id>)');
  process.exit(2);
}

const { files, skipped } = await readRepoLockfiles(values.repo);
for (const s of skipped) console.log(`skipped (too large): ${s}`);
if (files.length === 0) {
  console.log('No lockfiles found (package-lock.json, pnpm-lock.yaml, yarn.lock).');
  process.exit(0);
}
const installed: InstalledPackage[] = [];
const lockfiles = files.map((f) => parseLockfile(f.path, f.content));
for (const [i, f] of files.entries()) {
  const r = lockfiles[i]!;
  console.log(`${f.path}: ${r.kind ?? '?'}, ${r.packages.length} packages`);
  for (const w of r.warnings) console.log(`  warning: ${w}`);
  installed.push(...r.packages);
}

const osv = createOsvClient();

if (values.project) {
  try {
    process.loadEnvFile(fileURLToPath(new URL('../../../../.env', import.meta.url)));
  } catch {
    console.error('Could not load the repo-root .env file.');
    process.exit(1);
  }
  const config = loadConfig();
  if (!isLocalDatabaseUrl(config.DATABASE_URL)) {
    console.error('dev:deps --project only writes to the local database.');
    process.exit(1);
  }
  const { db, destroy } = createDb(config.DATABASE_URL);
  try {
    const now = new Date();
    const todo = await listDependencyFindingsToCheck(db, values.project, { now, commitSha: null });
    console.log(`\n${todo.length} dependency findings to check`);
    for (const f of todo) {
      const lookup = await osv.getVulnPackages(f.vulnId).catch((err: unknown) => ({
        error: err instanceof OsvApiError ? err.kind : 'unknown',
      }));
      const check = summarizeDependencyCheck(lookup, lockfiles);
      await recordDependencyCheck(db, values.project, f.id, check, { now, commitSha: null });
      const fixes = check.exposures.map((e) => `${e.name}@${e.installedVersion} -> ${e.fixedIn ?? 'no fix'}`);
      console.log(`  ${f.vulnId}: ${check.exposure}${fixes.length ? ` (${fixes.join(', ')})` : ''}`);
    }
  } finally {
    await destroy();
  }
  process.exit(0);
}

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
