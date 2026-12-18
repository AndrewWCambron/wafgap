/**
 * Dev-only: read a local checkout's source files for route discovery, plus tsconfig/jsconfig
 * files for import aliases.
 * The repo is untrusted: symlinks are never followed (they could point outside the checkout),
 * and the same size/count limits as discovery apply.
 */
import { lstat, readFile, readdir, realpath, stat } from 'node:fs/promises';
import { isAbsolute, join, relative, resolve, sep } from 'node:path';
import {
  LOCKFILE_NAMES,
  MAX_DISCOVERY_FILES,
  MAX_DISCOVERY_FILE_BYTES,
  MAX_LOCKFILE_BYTES,
  MAX_TSCONFIG_BYTES,
  TSCONFIG_FILE,
  type SourceFile,
} from '@wafgap/analyzer';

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
      const isConfig = TSCONFIG_FILE.test(entry.name);
      if (!entry.isFile() || !(SOURCE_EXT.test(entry.name) || isConfig)) continue;
      const st = await lstat(full);
      if (st.size > (isConfig ? MAX_TSCONFIG_BYTES : MAX_DISCOVERY_FILE_BYTES)) continue;
      files.push({ path: relative(root, full).split(sep).join('/'), content: await readFile(full, 'utf8') });
      if (files.length >= MAX_DISCOVERY_FILES) break;
    }
  }
  return files;
}

/**
 * Dev-only: read one file of a local checkout by its repo-relative path.
 * Rejects absolute paths, anything that resolves outside the repo (`../`, symlinks out),
 * non-regular files and files over the discovery size limit.
 */
export async function readRepoFile(root: string, relPath: string): Promise<SourceFile> {
  if (isAbsolute(relPath)) throw new Error(`Path must be relative to the repo: ${relPath}`);
  const realRoot = await realpath(root);
  let abs: string;
  try {
    abs = await realpath(resolve(realRoot, relPath));
  } catch {
    throw new Error(`File not found in the repo: ${relPath}`);
  }
  const rel = relative(realRoot, abs);
  if (rel === '' || rel.split(sep)[0] === '..' || isAbsolute(rel)) {
    throw new Error(`File is outside the repo: ${relPath}`);
  }
  const st = await stat(abs);
  if (!st.isFile()) throw new Error(`Not a file: ${relPath}`);
  if (st.size > MAX_DISCOVERY_FILE_BYTES) throw new Error(`File too large: ${relPath}`);
  return { path: rel.split(sep).join('/'), content: await readFile(abs, 'utf8') };
}

const MAX_LOCKFILES = 50;
const LOCKFILE_SET = new Set<string>(LOCKFILE_NAMES);

/**
 * Dev-only: find lockfiles anywhere in a local checkout (skipping node_modules, .git, build output).
 * Same untrusted-repo rules as readRepoSources: symlinks are never followed; oversize files are
 * reported in `skipped`, not read.
 */
export async function readRepoLockfiles(root: string): Promise<{ files: SourceFile[]; skipped: string[] }> {
  const files: SourceFile[] = [];
  const skipped: string[] = [];
  const dirs = [root];
  while (dirs.length && files.length < MAX_LOCKFILES) {
    const dir = dirs.pop()!;
    for (const entry of await readdir(dir, { withFileTypes: true })) {
      if (entry.isSymbolicLink()) continue;
      const full = join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) dirs.push(full);
        continue;
      }
      if (!entry.isFile() || !LOCKFILE_SET.has(entry.name)) continue;
      const rel = relative(root, full).split(sep).join('/');
      const st = await lstat(full);
      if (st.size > MAX_LOCKFILE_BYTES) {
        skipped.push(rel);
        continue;
      }
      files.push({ path: rel, content: await readFile(full, 'utf8') });
      if (files.length >= MAX_LOCKFILES) break;
    }
  }
  return { files: files.sort((a, b) => a.path.localeCompare(b.path)), skipped };
}
