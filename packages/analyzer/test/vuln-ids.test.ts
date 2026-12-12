import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { extractVulnIds, MAX_DESCRIPTION_CHARS, MAX_VULN_IDS_PER_DESCRIPTION } from '../src/index.js';

const ids = (d: string | null | undefined) => extractVulnIds(d).map((c) => c.id);

test('extractVulnIds: Cloudflare managed-rule format', () => {
  assert.deepEqual(extractVulnIds('Atlassian Confluence - Code Injection - CVE:CVE-2022-26134'), [
    { id: 'CVE-2022-26134', kind: 'cve', via: 'explicit' },
  ]);
});

test('extractVulnIds: accepted CVE spellings normalize to CVE-YYYY-NNNN', () => {
  assert.deepEqual(ids('CVE-2021-44228'), ['CVE-2021-44228']);
  assert.deepEqual(ids('cve-2021-44228'), ['CVE-2021-44228']);
  assert.deepEqual(ids('CVE_2021_44228'), ['CVE-2021-44228']);
  assert.deepEqual(ids('(CVE-2014-0160)'), ['CVE-2014-0160'], 'leading zeros kept');
  assert.deepEqual(ids('CVE-2023-1234567'), ['CVE-2023-1234567'], '7-digit sequence');
});

test('extractVulnIds: GHSA IDs', () => {
  assert.deepEqual(extractVulnIds('Ruby - Integer Overflow - GHSA-87fm-7w84-j2px'), [
    { id: 'GHSA-87fm-7w84-j2px', kind: 'ghsa', via: 'explicit' },
  ]);
  assert.deepEqual(ids('ghsa-87FM-7W84-J2PX'), ['GHSA-87fm-7w84-j2px'], 'normalized case');
  assert.deepEqual(ids('GHSA-87fm-7w84-j2pa'), [], 'a is not in the GHSA alphabet');
  assert.deepEqual(ids('GHSA-87fm-7w84-j2pxx'), [], 'too long');
  assert.deepEqual(ids('GHSA-87fm-7w84'), [], 'too short');
  assert.deepEqual(ids('CVE-2021-44228 and GHSA-7x2q-68qv-6p8x'), ['CVE-2021-44228', 'GHSA-7x2q-68qv-6p8x'], 'mixed, in order');
});

test('extractVulnIds: several IDs, comma-separated, deduped in first-seen order', () => {
  assert.deepEqual(ids('Wordpress - Code Injection, File Inclusion - CVE:CVE-2019-8943, CVE:CVE-2019-8942'), [
    'CVE-2019-8943',
    'CVE-2019-8942',
  ]);
  assert.deepEqual(ids('CVE-2021-44228 cve-2021-44228 CVE:CVE-2021-45046'), ['CVE-2021-44228', 'CVE-2021-45046']);
});

test('extractVulnIds: invalid CVE shapes are ignored', () => {
  for (const d of [
    'CVE-21-1234', // 2-digit year
    'CVE-2021-123', // 3-digit sequence
    'CVE-2021-12345678', // 8-digit sequence
    'CVE-1998-1234', // before CVE existed
    'CVE-2100-1234', // out of range
    'XCVE-2021-44228', // glued to a word
    'CVE2021-44228', // no separator
  ]) {
    assert.deepEqual(ids(d), [], d);
  }
});

test('extractVulnIds: what may follow a CVE', () => {
  assert.deepEqual(ids('see CVE-2021-44228.'), ['CVE-2021-44228']);
  assert.deepEqual(ids('CVE-2021-44228a'), ['CVE-2021-44228']);
  assert.deepEqual(ids('CVE-2021-442289999'), [], 'a longer digit run is not truncated into a match');
});

test('extractVulnIds: null and empty input', () => {
  assert.deepEqual(extractVulnIds(null), []);
  assert.deepEqual(extractVulnIds(undefined), []);
  assert.deepEqual(extractVulnIds(''), []);
  assert.deepEqual(extractVulnIds('SQLi - test rule'), []);
});

test('extractVulnIds: limits', () => {
  const many = Array.from({ length: 15 }, (_, i) => `CVE-2024-${String(1000 + i)}`).join(', ');
  assert.equal(extractVulnIds(many).length, MAX_VULN_IDS_PER_DESCRIPTION);
  const late = 'x'.repeat(MAX_DESCRIPTION_CHARS) + ' CVE-2021-44228';
  assert.deepEqual(extractVulnIds(late), [], 'text past the cap is ignored');
});

test('extractVulnIds: aliases for real managed rules that name no ID', () => {
  assert.deepEqual(extractVulnIds('Log4j Headers'), [
    { id: 'CVE-2021-44228', kind: 'cve', via: 'alias' },
    { id: 'CVE-2021-45046', kind: 'cve', via: 'alias' },
  ]);
  assert.deepEqual(ids('Log4j URI'), ['CVE-2021-44228', 'CVE-2021-45046']);
  assert.deepEqual(ids('Shellshock'), ['CVE-2014-6271', 'CVE-2014-7169']);
  assert.deepEqual(ids('  log4j headers '), ['CVE-2021-44228', 'CVE-2021-45046'], 'case and whitespace');
  assert.deepEqual(ids('Log4j-ish custom rule'), [], 'only exact names');
  assert.deepEqual(ids('Log4j Headers v2'), []);
});

test('extractVulnIds: an explicit ID wins over an alias', () => {
  assert.deepEqual(extractVulnIds('Log4j Headers - CVE:CVE-2021-44228'), [{ id: 'CVE-2021-44228', kind: 'cve', via: 'explicit' }]);
});

// The 49 rule descriptions of the Cloudflare Managed Free Ruleset, from the Rulesets API on our zone (2026-12-12).
const FREE_RULESET = readFileSync(new URL('./fixtures/cf-managed-free-ruleset.txt', import.meta.url), 'utf8')
  .split('\n')
  .filter(Boolean);

test('real data: every description in the Cloudflare Managed Free Ruleset', () => {
  assert.equal(FREE_RULESET.length, 49);
  const got = Object.fromEntries(FREE_RULESET.map((d) => [d, ids(d)]));

  // Spot checks across every format the ruleset uses.
  assert.deepEqual(got['React - RCE - CVE:CVE-2025-55182'], ['CVE-2025-55182']);
  assert.deepEqual(got['React - Remote Code Execution - CVE:CVE-2025-55182 - 2'], ['CVE-2025-55182'], 'trailing "- 2" is not a sequence');
  assert.deepEqual(got['React Router - Router and Remix Vulnerability - CVE:CVE-2025-43864, CVE:CVE-2025-43865'], ['CVE-2025-43864', 'CVE-2025-43865']);
  assert.deepEqual(
    got['PHP Remote Code Execution Attack (CVE-2026-109618, CVE-2026-109619, CVE-2026-115560, CVE-2026-126714) #6'],
    ['CVE-2026-109618', 'CVE-2026-109619', 'CVE-2026-115560', 'CVE-2026-126714'],
  );
  assert.deepEqual(got['PHP Remote Code Execution Attack (CVE-2026-109618, CVE-2026-109619) #2'], ['CVE-2026-109618', 'CVE-2026-109619']);
  assert.deepEqual(
    got['Wordpress:Plugin:W3 Total Cache, Wordpress:Plugin:WP Super Cache - Code Injection - CVE:CVE-2013-2010'],
    ['CVE-2013-2010'],
  );
  assert.deepEqual(got['Ruby - Regexp Compiled Program Size - GHSA-3p8q-wmhx-vm2w'], ['GHSA-3p8q-wmhx-vm2w']);

  // Every description that mentions CVE or GHSA yields at least one ID; the rest yield nothing unless aliased.
  const aliased = new Set(['Log4j Headers', 'Log4j URI', 'Shellshock']);
  for (const d of FREE_RULESET) {
    const mentions = /CVE|GHSA/i.test(d);
    if (mentions) assert.ok(got[d]!.length > 0, `expected IDs: ${d}`);
    else if (aliased.has(d)) assert.ok(got[d]!.length > 0, `expected alias: ${d}`);
    else assert.deepEqual(got[d], [], `expected none: ${d}`);
  }

  const withIds = FREE_RULESET.filter((d) => got[d]!.length > 0).length;
  assert.equal(withIds, 38, '32 CVE + 3 GHSA + 3 aliased rules');
});
