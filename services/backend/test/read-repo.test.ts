import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { readRepoSources } from '../src/cli/read-repo.js';

test('SECURITY: readRepoSources skips symlinks, vendored and build dirs, and non-source files', async () => {
  const root = await mkdtemp(join(tmpdir(), 'wafgap-repo-'));
  const outside = await mkdtemp(join(tmpdir(), 'wafgap-outside-'));
  try {
    await mkdir(join(root, 'src/routes'), { recursive: true });
    await mkdir(join(root, 'node_modules/pkg'), { recursive: true });
    await mkdir(join(root, 'dist'), { recursive: true });
    await writeFile(join(root, 'src/app.ts'), 'export {}');
    await writeFile(join(root, 'src/routes/users.js'), 'module.exports = 1');
    await writeFile(join(root, 'src/README.md'), '# not code');
    await writeFile(join(root, 'node_modules/pkg/index.js'), 'vendored');
    await writeFile(join(root, 'dist/app.js'), 'built');
    await writeFile(join(outside, 'secret.js'), 'const secret = 1');
    await symlink(outside, join(root, 'src/linked-dir'));
    await symlink(join(outside, 'secret.js'), join(root, 'src/linked-file.js'));

    const files = await readRepoSources(root);
    assert.deepEqual(files.map((f) => f.path).sort(), ['src/app.ts', 'src/routes/users.js']);
    assert.ok(!files.some((f) => f.content.includes('secret')));
  } finally {
    await rm(root, { recursive: true, force: true });
    await rm(outside, { recursive: true, force: true });
  }
});
