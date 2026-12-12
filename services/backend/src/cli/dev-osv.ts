/**
 * Dev-only (M2.5): look up vulnerability IDs on OSV.dev and print the affected packages.
 * Free, no API key; sends only the public IDs.
 *
 *   pnpm --filter @wafgap/backend dev:osv -- CVE-2025-55182 [GHSA-... ...]
 */
import { createOsvClient, type PackageRange } from '@wafgap/osv';

const args = process.argv.slice(2).filter((a) => a !== '--');
if (args.length === 0) {
  console.error('Usage: dev:osv -- <CVE or GHSA id> [...]');
  process.exit(2);
}

function fmtRange(r: PackageRange): string {
  return r.events.map((e) => Object.entries(e).map(([k, v]) => `${k} ${v}`)[0]).join(', ');
}

const osv = createOsvClient();
let failed = false;
for (const id of args) {
  try {
    const r = await osv.getVulnPackages(id);
    if (!r.found) {
      console.log(`${id}: not in OSV (closed-source or unknown): no dependency exposure`);
      continue;
    }
    console.log(`${id}: ${r.summary ?? '(no summary)'}`);
    console.log(`  read: ${r.advisoryIds.join(', ')}${r.aliases.length ? `  (aliases: ${r.aliases.join(', ')})` : ''}`);
    if (r.packages.length === 0) console.log('  no package ranges (git/commit data only)');
    for (const p of r.packages) {
      console.log(`  ${p.ecosystem} ${p.name}  [from ${p.sources.join(', ')}]`);
      for (const rg of p.ranges) console.log(`    ${rg.type}: ${fmtRange(rg)}`);
      if (p.versions.length) console.log(`    versions: ${p.versions.length}${p.versionsTruncated ? '+ (truncated)' : ''}`);
    }
  } catch (err) {
    failed = true;
    const e = err as { name?: string; kind?: string; message?: string };
    console.log(`${id}: ${e.name ?? 'Error'} (${e.kind ?? '?'}): ${e.message}`);
  }
}
process.exit(failed ? 1 : 0);
