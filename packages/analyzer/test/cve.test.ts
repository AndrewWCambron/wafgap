import { test } from 'node:test';
import assert from 'node:assert/strict';
import { extractCves, MAX_CVES_PER_DESCRIPTION, MAX_DESCRIPTION_CHARS } from '../src/index.js';

const ids = (d: string | null | undefined) => extractCves(d).map((c) => c.id);

test('extractCves: Cloudflare managed-rule format', () => {
  assert.deepEqual(extractCves('Apache Struts - Remote Code Execution - CVE:CVE-2017-5638'), [
    { id: 'CVE-2017-5638', via: 'explicit' },
  ]);
});

test('extractCves: accepted spellings normalize to CVE-YYYY-NNNN', () => {
  assert.deepEqual(ids('CVE-2021-44228'), ['CVE-2021-44228']);
  assert.deepEqual(ids('cve-2021-44228'), ['CVE-2021-44228']);
  assert.deepEqual(ids('CVE_2021_44228'), ['CVE-2021-44228']);
  assert.deepEqual(ids('(CVE-2014-0160)'), ['CVE-2014-0160'], 'leading zeros kept');
  assert.deepEqual(ids('CVE-2023-1234567'), ['CVE-2023-1234567'], '7-digit sequence');
});

test('extractCves: several CVEs, comma-separated, deduped in first-seen order', () => {
  assert.deepEqual(ids('Ivanti - Auth Bypass - CVE:CVE-2023-46805, CVE:CVE-2024-21887'), ['CVE-2023-46805', 'CVE-2024-21887']);
  assert.deepEqual(ids('CVE-2021-44228 cve-2021-44228 CVE:CVE-2021-45046'), ['CVE-2021-44228', 'CVE-2021-45046']);
});

test('extractCves: invalid shapes are ignored', () => {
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

test('extractCves: trailing punctuation or letters after the sequence do not break a match', () => {
  assert.deepEqual(ids('see CVE-2021-44228.'), ['CVE-2021-44228']);
  assert.deepEqual(ids('CVE-2021-44228a'), ['CVE-2021-44228']);
  assert.deepEqual(ids('CVE-2021-442289999'), [], 'a longer digit run is not truncated into a match');
});

test('extractCves: null and empty input', () => {
  assert.deepEqual(extractCves(null), []);
  assert.deepEqual(extractCves(undefined), []);
  assert.deepEqual(extractCves(''), []);
  assert.deepEqual(extractCves('SQLi - test rule'), []);
});

test('extractCves: limits', () => {
  const many = Array.from({ length: 15 }, (_, i) => `CVE-2024-${String(1000 + i)}`).join(', ');
  assert.equal(extractCves(many).length, MAX_CVES_PER_DESCRIPTION);
  const late = 'x'.repeat(MAX_DESCRIPTION_CHARS) + ' CVE-2021-44228';
  assert.deepEqual(extractCves(late), [], 'text past the cap is ignored');
});

test('extractCves: alias for an observed managed rule that names no CVE', () => {
  assert.deepEqual(extractCves('Log4j Headers'), [
    { id: 'CVE-2021-44228', via: 'alias' },
    { id: 'CVE-2021-45046', via: 'alias' },
  ]);
  assert.deepEqual(ids('  log4j headers '), ['CVE-2021-44228', 'CVE-2021-45046'], 'case and whitespace');
  assert.deepEqual(ids('Log4j-ish custom rule'), [], 'only exact names');
  assert.deepEqual(ids('Log4j Headers v2'), []);
});

test('extractCves: an explicit CVE wins over an alias', () => {
  assert.deepEqual(extractCves('Log4j Headers - CVE:CVE-2021-44228'), [{ id: 'CVE-2021-44228', via: 'explicit' }]);
});
