/**
 * Reads what the worker jobs need from a project's repo at one commit, through the GitHub App.
 * The repo is untrusted: paths were checked by getTree (isSafeRepoPath), every read is size-capped,
 * and the number of files read per commit is capped to stay well inside GitHub's rate limit
 * (5,000 requests/hour per installation). Results are cached per commit in this instance's memory.
 */
import { createHash } from 'node:crypto';
import {
  LOCKFILE_NAMES,
  MAX_DISCOVERY_FILE_BYTES,
  MAX_LOCKFILE_BYTES,
  MAX_MANIFEST_BYTES,
  MAX_MANIFEST_FILES,
  MANIFEST_FILE,
  MAX_TSCONFIG_BYTES,
  MAX_TSCONFIG_FILES,
  TSCONFIG_FILE,
  type SourceFile,
} from '@wafgap/analyzer';
import type { GitHubClient, RepoTree } from './client.js';

/** Source files read per commit for route discovery. */
export const MAX_REPO_SOURCE_FILES = 300;
/** Total bytes of source read per commit. */
export const MAX_REPO_SOURCE_BYTES = 8 * 1024 * 1024;
export const MAX_REPO_LOCKFILES = 20;
const FETCH_CONCURRENCY = 8;
const CACHE_ENTRIES = 8;

const SOURCE_EXT = /\.(c|m)?(j|t)sx?$/;
const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'coverage', '.next', 'out', 'vendor']);
const LOCKFILE_SET = new Set<string>(LOCKFILE_NAMES);

export interface RepoRef {
  githubInstallationId: number;
  githubRepo: string;
  githubDefaultBranch: string;
}

export interface RepoSnapshot {
  sha: string;
  /** Source files, plus tsconfig/jsconfig files (read for import aliases, ignored by discovery). */
  sources: SourceFile[];
  /** Source files left out by the caps (count). */
  skippedSources: number;
  tree: RepoTree;
}

const inSkippedDir = (path: string) => path.split('/').slice(0, -1).some((d) => SKIP_DIRS.has(d));

/** Which source files to read: test files and declaration files last, then by path; capped. */
export function pickSourceFiles(tree: RepoTree): { paths: string[]; skipped: number } {
  const candidates = tree.files
    .filter((f) => SOURCE_EXT.test(f.path) && !/\.d\.(c|m)?ts$/.test(f.path) && !inSkippedDir(f.path) && f.size <= MAX_DISCOVERY_FILE_BYTES)
    .sort((a, b) => {
      const ta = /(^|\/)(test|tests|__tests__)\/|\.(test|spec)\./.test(a.path) ? 1 : 0;
      const tb = /(^|\/)(test|tests|__tests__)\/|\.(test|spec)\./.test(b.path) ? 1 : 0;
      return ta - tb || a.path.localeCompare(b.path);
    });
  const paths: string[] = [];
  let bytes = 0;
  for (const f of candidates) {
    if (paths.length >= MAX_REPO_SOURCE_FILES || bytes + f.size > MAX_REPO_SOURCE_BYTES) break;
    paths.push(f.path);
    bytes += f.size;
  }
  return { paths, skipped: candidates.length - paths.length };
}

/** tsconfig/jsconfig files, shallowest first, so analyses can follow `@/…` imports. Capped. */
export function pickConfigFiles(tree: RepoTree): string[] {
  return tree.files
    .filter((f) => TSCONFIG_FILE.test(f.path) && !inSkippedDir(f.path) && f.size <= MAX_TSCONFIG_BYTES)
    .map((f) => f.path)
    .sort((a, b) => a.split('/').length - b.split('/').length || a.localeCompare(b))
    .slice(0, MAX_TSCONFIG_FILES);
}

/** Dependency manifests for framework detection (package.json, requirements*.txt, …), shallowest first. Capped. */
export function pickManifestFiles(tree: RepoTree): string[] {
  return tree.files
    .filter((f) => MANIFEST_FILE.test(f.path) && !inSkippedDir(f.path) && f.size <= MAX_MANIFEST_BYTES)
    .map((f) => f.path)
    .sort((a, b) => a.split('/').length - b.split('/').length || a.localeCompare(b))
    .slice(0, MAX_MANIFEST_FILES);
}

export function pickLockfiles(tree: RepoTree): string[] {
  return tree.files
    .filter((f) => LOCKFILE_SET.has(f.path.split('/').pop()!) && !inSkippedDir(f.path) && f.size <= MAX_LOCKFILE_BYTES)
    .map((f) => f.path)
    .sort()
    .slice(0, MAX_REPO_LOCKFILES);
}

/** Identifies exactly what was sent for an analysis: paths and contents. Stored as analyzed_file_sha. */
export function filesFingerprint(files: readonly SourceFile[]): string {
  const h = createHash('sha256');
  for (const f of files) h.update(`${f.path}\0${f.content.length}\0${f.content}\0`);
  return h.digest('hex');
}

async function mapLimit<T, R>(items: readonly T[], limit: number, fn: (t: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let next = 0;
  await Promise.all(
    Array.from({ length: Math.min(limit, items.length) }, async () => {
      while (next < items.length) {
        const i = next++;
        out[i] = await fn(items[i]!);
      }
    }),
  );
  return out;
}

export function createRepoReader(gh: GitHubClient) {
  const cache = new Map<string, Promise<RepoSnapshot>>();

  async function readFiles(ref: RepoRef, sha: string, paths: readonly string[], maxBytes: number): Promise<SourceFile[]> {
    const read = await mapLimit(paths, FETCH_CONCURRENCY, async (path) => {
      try {
        const content = await gh.getFileAtRef(ref.githubInstallationId, ref.githubRepo, path, sha, maxBytes);
        return content === null ? null : { path, content };
      } catch (err) {
        // A binary or oversize file is skipped; anything else (auth, network) fails the job.
        const kind = (err as { kind?: string }).kind;
        if (kind === 'binary' || kind === 'too_large') return null;
        throw err;
      }
    });
    return read.filter((f): f is SourceFile => f !== null);
  }

  return {
    /** HEAD of the default branch, or null when the branch is gone. */
    head(ref: RepoRef): Promise<string | null> {
      return gh.getHeadSha(ref.githubInstallationId, ref.githubRepo, ref.githubDefaultBranch);
    },

    /** Source files at `sha`, cached per (installation, repo, sha) in this instance. */
    snapshot(ref: RepoRef, sha: string): Promise<RepoSnapshot> {
      const key = `${ref.githubInstallationId}:${ref.githubRepo}:${sha}`;
      const hit = cache.get(key);
      if (hit) return hit;
      const p = (async () => {
        const tree = await gh.getTree(ref.githubInstallationId, ref.githubRepo, sha);
        const { paths, skipped } = pickSourceFiles(tree);
        const [sources, configs] = await Promise.all([
          readFiles(ref, sha, paths, MAX_DISCOVERY_FILE_BYTES),
          readFiles(ref, sha, pickConfigFiles(tree), MAX_TSCONFIG_BYTES),
        ]);
        return { sha, sources: [...sources, ...configs], skippedSources: skipped, tree };
      })();
      cache.set(key, p);
      p.catch(() => cache.delete(key));
      while (cache.size > CACHE_ENTRIES) cache.delete(cache.keys().next().value!);
      return p;
    },

    /** Specific files at `sha` (the analysis files), size-capped. Missing files are left out. */
    files(ref: RepoRef, sha: string, paths: readonly string[]): Promise<SourceFile[]> {
      return readFiles(ref, sha, paths, MAX_DISCOVERY_FILE_BYTES);
    },

    /** Dependency manifests in a snapshot's tree (only read when discovery found no routes). */
    manifests(ref: RepoRef, snapshot: RepoSnapshot): Promise<SourceFile[]> {
      return readFiles(ref, snapshot.sha, pickManifestFiles(snapshot.tree), MAX_MANIFEST_BYTES);
    },

    /** Lockfiles in the tree at `sha`. */
    async lockfiles(ref: RepoRef, sha: string): Promise<SourceFile[]> {
      const tree = await gh.getTree(ref.githubInstallationId, ref.githubRepo, sha);
      return readFiles(ref, sha, pickLockfiles(tree), MAX_LOCKFILE_BYTES);
    },
  };
}
export type RepoReader = ReturnType<typeof createRepoReader>;
