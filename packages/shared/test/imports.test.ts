import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';

/**
 * DECISIONS #37: @wafgap/shared is bundled by Next.js (Turbopack), which doesn't map `./x.js` to
 * `./x.ts`. So, unlike the other packages, its relative imports have no extension.
 */
test('shared src: relative imports have no .js extension', () => {
  const dir = new URL('../src/', import.meta.url);
  for (const f of readdirSync(dir).filter((n) => n.endsWith('.ts'))) {
    const bad = readFileSync(new URL(f, dir), 'utf8').match(/from\s+['"]\.\.?\/[^'"]+\.js['"]/g);
    assert.equal(bad, null, `${f}: ${bad}`);
  }
});
