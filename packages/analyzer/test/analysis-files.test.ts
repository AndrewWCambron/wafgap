import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analysisFiles, MAX_FILES } from '../src/index.js';

const f = (path: string, content = '') => ({ path, content });

test('handler first, then direct local imports in order; packages and unknown paths ignored', () => {
  const files = [
    f('src/routes/api.js', "import { Router } from 'express';\nimport { db } from '../db.js';\nconst h = require('../lib/html');\nexport { x } from './shared.ts';\nimport('./lazy.js');"),
    f('src/db.js', "import './deep.js';"),
    f('src/lib/html.js'),
    f('src/routes/shared.ts'),
    f('src/routes/lazy.js'),
    f('src/deep.js'),
  ];
  assert.deepEqual(
    analysisFiles('src/routes/api.js', files).map((x) => x.path),
    ['src/routes/api.js', 'src/db.js', 'src/lib/html.js', 'src/routes/shared.ts'],
    'capped at MAX_FILES, no transitive imports',
  );
  assert.equal(MAX_FILES, 4);
  assert.deepEqual(analysisFiles('src/routes/api.js', files, 10).map((x) => x.path).at(-1), 'src/routes/lazy.js');
});

test('TS ESM .js specifiers resolve to .ts; index files; no duplicates; missing handler → []', () => {
  const files = [f('src/a.ts', "import { b } from './b.js';\nimport { b as c } from './b.js';\nimport d from './dir';\nimport e from './missing.js';"), f('src/b.ts'), f('src/dir/index.ts')];
  assert.deepEqual(analysisFiles('src/a.ts', files).map((x) => x.path), ['src/a.ts', 'src/b.ts', 'src/dir/index.ts']);
  assert.deepEqual(analysisFiles('src/nope.js', files), []);
});

test('SECURITY: imports cannot reach outside the repo file list', () => {
  const files = [f('src/a.js', "import x from '../../../etc/passwd';\nimport y from '/abs/path.js';"), f('etc/passwd')];
  assert.deepEqual(analysisFiles('src/a.js', files).map((x) => x.path), ['src/a.js']);
});

test('unparseable handler still returns itself', () => {
  assert.deepEqual(analysisFiles('a.js', [f('a.js', 'import {')]).map((x) => x.path), ['a.js']);
});
