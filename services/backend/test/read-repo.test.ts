import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { readRepoFile, readRepoLockfiles, readRepoSources } from '../src/cli/read-repo.js';

test('SECURITY: readRepoFile only reads regular files inside the repo', async () => {
  const root = await mkdtemp(join(tmpdir(), 'wafgap-repo-'));
  const outside = await mkdtemp(join(tmpdir(), 'wafgap-outside-'));
  try {
    await mkdir(join(root, 'src/lib'), { recursive: true });
    await writeFile(join(root, 'src/app.js'), 'app');
    await writeFile(join(root, 'src/lib/db.js'), 'db');
    await writeFile(join(outside, 'secret.js'), 'secret');
    await symlink(join(outside, 'secret.js'), join(root, 'src/out-link.js'));
    await symlink(join(root, 'src/lib/db.js'), join(root, 'src/in-link.js'));

    assert.deepEqual(await readRepoFile(root, 'src/app.js'), { path: 'src/app.js', content: 'app' });
    assert.deepEqual(await readRepoFile(root, './src/lib/../app.js'), { path: 'src/app.js', content: 'app' });
    // a symlink that stays inside the repo resolves to its target
    assert.deepEqual(await readRepoFile(root, 'src/in-link.js'), { path: 'src/lib/db.js', content: 'db' });

    await assert.rejects(readRepoFile(root, '../' + join(outside.split('/').pop()!, 'secret.js')), /outside the repo|not found/);
    await assert.rejects(readRepoFile(root, join(outside, 'secret.js')), /must be relative/);
    await assert.rejects(readRepoFile(root, 'src/out-link.js'), /outside the repo/);
    await assert.rejects(readRepoFile(root, 'src'), /Not a file/);
    await assert.rejects(readRepoFile(root, '.'), /outside the repo/);
    await assert.rejects(readRepoFile(root, 'missing.js'), /not found/);
  } finally {
    await rm(root, { recursive: true, force: true });
    await rm(outside, { recursive: true, force: true });
  }
});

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
    await writeFile(join(root, 'tsconfig.json'), '{}');
    await writeFile(join(root, 'src/package.json'), '{}');
    await writeFile(join(root, 'node_modules/pkg/index.js'), 'vendored');
    await writeFile(join(root, 'dist/app.js'), 'built');
    await writeFile(join(outside, 'secret.js'), 'const secret = 1');
    await symlink(outside, join(root, 'src/linked-dir'));
    await symlink(join(outside, 'secret.js'), join(root, 'src/linked-file.js'));

    const files = await readRepoSources(root);
    assert.deepEqual(files.map((f) => f.path).sort(), ['src/app.ts', 'src/routes/users.js', 'tsconfig.json']);
    assert.ok(!files.some((f) => f.content.includes('secret')));
  } finally {
    await rm(root, { recursive: true, force: true });
    await rm(outside, { recursive: true, force: true });
  }
});

test('SECURITY: readRepoLockfiles finds nested lockfiles, skips symlinks and node_modules', async () => {
  const root = await mkdtemp(join(tmpdir(), 'wafgap-repo-'));
  const outside = await mkdtemp(join(tmpdir(), 'wafgap-outside-'));
  try {
    await mkdir(join(root, 'apps/web'), { recursive: true });
    await mkdir(join(root, 'node_modules/dep'), { recursive: true });
    await mkdir(join(root, 'linked'), { recursive: true });
    await writeFile(join(root, 'pnpm-lock.yaml'), 'root');
    await writeFile(join(root, 'apps/web/package-lock.json'), 'web');
    await writeFile(join(root, 'node_modules/dep/yarn.lock'), 'vendored');
    await writeFile(join(root, 'Gemfile.lock'), 'ruby');
    await writeFile(join(outside, 'yarn.lock'), 'secret');
    await symlink(join(outside, 'yarn.lock'), join(root, 'linked/yarn.lock'));
    await symlink(outside, join(root, 'out-dir'));

    const { files, skipped } = await readRepoLockfiles(root);
    assert.deepEqual(files, [
      { path: 'apps/web/package-lock.json', content: 'web' },
      { path: 'pnpm-lock.yaml', content: 'root' },
    ]);
    assert.deepEqual(skipped, []);
  } finally {
    await rm(root, { recursive: true, force: true });
    await rm(outside, { recursive: true, force: true });
  }
});
