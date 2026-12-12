/**
 * Dev-only: read a local checkout's source files for route discovery.
 * The repo is untrusted: symlinks are never followed (they could point outside the checkout),
 * and the same size/count limits as discovery apply.
 */
import { lstat, readFile, readdir } from 'node:fs/promises';
import { join, relative, sep } from 'node:path';
import { MAX_DISCOVERY_FILES, MAX_DISCOVERY_FILE_BYTES, type SourceFile } from '@wafgap/analyzer';

const SOURCE_EXT = /\.(c|m)?(j|t)sx?$/;
const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'coverage', '.next', 'out']);

export async function readRepoSources(root: string): Promise<SourceFile[]> {
  const files: SourceFile[] = [];
  const dirs = [root];
  while (dirs.length && files.length < MAX_DISCOVERY_FILES) {
    const dir = dirs.pop()!;
    for (const entry of await readdir(dir, { withFileTypes: true })) {
      if (entry.isSymbolicLink()) continue;
      const full = join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) dirs.push(full);
        continue;
      }
      if (!entry.isFile() || !SOURCE_EXT.test(entry.name)) continue;
      const st = await lstat(full);
      if (st.size > MAX_DISCOVERY_FILE_BYTES) continue;
      files.push({ path: relative(root, full).split(sep).join('/'), content: await readFile(full, 'utf8') });
      if (files.length >= MAX_DISCOVERY_FILES) break;
    }
  }
  return files;
}
