/**
 * Import aliases from tsconfig.json / jsconfig.json `paths` (e.g. Next.js's `@/*`), so the files
 * sent for an analysis include the helpers a handler imports as `@/lib/db`. Pure, no I/O.
 *
 * The config files come from the repo, which is untrusted (THREAT_MODEL T6): they are parsed as
 * JSON (comments and trailing commas allowed, as TypeScript allows), validated with zod, capped in
 * size, entries and `extends` hops, and a resolved path can only ever be a file in the repo's list.
 *
 * TypeScript's rules (modules reference): `paths` values resolve against `baseUrl` when set, else
 * against the directory of the tsconfig that defines them; the pattern with the longest prefix
 * before `*` wins; `extends` inherits options, nearer configs override. Before TypeScript 6,
 * `baseUrl` was also a lookup root for bare specifiers: that is the fallback when no pattern
 * matches, and only for specifiers that name a file present in the repo.
 */
import { z } from 'zod';
import type { SourceFile } from './express.js';
import { dirname, joinWithin, resolveStem } from './modules.js';

/** Config files the snapshot reads alongside the sources. Lookup uses only tsconfig.json / jsconfig.json; others via `extends`. */
export const TSCONFIG_FILE = /(^|\/)(tsconfig|jsconfig)(\.[\w-]+)*\.json$/;
export const MAX_TSCONFIG_BYTES = 256 * 1024;
export const MAX_TSCONFIG_FILES = 20;
const MAX_EXTENDS_HOPS = 5;
const MAX_PATH_PATTERNS = 100;
const MAX_TARGETS_PER_PATTERN = 10;

const TsconfigSchema = z.object({
  extends: z.union([z.string(), z.array(z.string())]).optional(),
  compilerOptions: z
    .object({
      baseUrl: z.string().optional(),
      paths: z.record(z.string(), z.array(z.string())).optional(),
    })
    .optional(),
});

/** Rewrites the text outside JSON string literals with `onCode`; string literals are kept as is. */
function scan(text: string, onCode: (c: string) => string): string {
  let out = '';
  let i = 0;
  while (i < text.length) {
    const q = text.indexOf('"', i);
    const end = q === -1 ? text.length : q;
    out += onCode(text.slice(i, end));
    if (q === -1) break;
    let j = q + 1;
    while (j < text.length && text[j] !== '"') j += text[j] === '\\' ? 2 : 1;
    out += text.slice(q, j + 1);
    i = j + 1;
  }
  return out;
}

/** JSONC → JSON: drops // and /* *\/ comments, then trailing commas, leaving strings intact. */
export function stripJsonc(text: string): string {
  // Comments first. A comment can contain a quote, so it is found by walking, not by scan().
  let noComments = '';
  let i = 0;
  while (i < text.length) {
    const c = text[i]!;
    if (c === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"') j += text[j] === '\\' ? 2 : 1;
      noComments += text.slice(i, j + 1);
      i = j + 1;
    } else if (c === '/' && text[i + 1] === '/') {
      while (i < text.length && text[i] !== '\n') i++;
    } else if (c === '/' && text[i + 1] === '*') {
      const end = text.indexOf('*/', i + 2);
      i = end === -1 ? text.length : end + 2;
    } else {
      noComments += c;
      i++;
    }
  }
  // Then trailing commas. A trailing comma and its bracket are never separated by a string,
  // so replacing within each stretch of code between strings is exact.
  return scan(noComments, (code) => code.replace(/,(\s*[}\]])/g, '$1'));
}

type Tsconfig = z.infer<typeof TsconfigSchema>;

function parseTsconfig(content: string): Tsconfig | null {
  if (content.length > MAX_TSCONFIG_BYTES) return null;
  let json: unknown;
  try {
    json = JSON.parse(stripJsonc(content));
  } catch {
    return null;
  }
  const r = TsconfigSchema.safeParse(json);
  return r.success ? r.data : null;
}

interface Effective {
  /** Repo-relative directory `baseUrl` points at, or null. */
  baseUrl: string | null;
  paths: { patterns: [string, string[]][]; dir: string } | null;
}

export interface ImportResolver {
  /** A non-relative specifier imported by `fromFile` → a file in the repo, or null. */
  resolve(fromFile: string, spec: string): string | null;
}

/**
 * Builds a resolver from the tsconfig/jsconfig files in `files`. `known` is the set of files an
 * alias may resolve to (the caller passes source files only).
 */
export function createImportResolver(files: readonly SourceFile[], known: ReadonlySet<string>): ImportResolver {
  const configs = new Map(files.filter((f) => TSCONFIG_FILE.test(f.path)).map((f) => [f.path, f.content]));
  const parsed = new Map<string, Tsconfig | null>();
  const effective = new Map<string, Effective | null>();

  const load = (path: string): Tsconfig | null => {
    if (!parsed.has(path)) parsed.set(path, configs.has(path) ? parseTsconfig(configs.get(path)!) : null);
    return parsed.get(path)!;
  };

  /** Only relative `extends` can be followed: package configs (`@tsconfig/next`) aren't in the repo. */
  const extendsPath = (from: string, spec: string): string | null => {
    if (!spec.startsWith('.')) return null;
    const p = joinWithin(dirname(from), spec);
    if (!p) return null;
    if (configs.has(p)) return p;
    return configs.has(`${p}.json`) ? `${p}.json` : null;
  };

  const compute = (path: string, hops: number, seen: Set<string>): Effective | null => {
    const cfg = load(path);
    if (!cfg) return null;
    const dir = dirname(path);
    let out: Effective = { baseUrl: null, paths: null };
    if (hops < MAX_EXTENDS_HOPS) {
      const parents = cfg.extends === undefined ? [] : Array.isArray(cfg.extends) ? cfg.extends : [cfg.extends];
      // Later entries of an extends array override earlier ones.
      for (const spec of parents) {
        const parent = extendsPath(path, spec);
        if (!parent || seen.has(parent)) continue;
        const e = compute(parent, hops + 1, new Set([...seen, parent]));
        if (e) out = { baseUrl: e.baseUrl ?? out.baseUrl, paths: e.paths ?? out.paths };
      }
    }
    const opts = cfg.compilerOptions;
    if (opts?.baseUrl !== undefined) out.baseUrl = joinWithin(dir, opts.baseUrl);
    if (opts?.paths) out.paths = { patterns: Object.entries(opts.paths).slice(0, MAX_PATH_PATTERNS), dir };
    return out;
  };

  const effectiveFor = (configPath: string): Effective | null => {
    if (!effective.has(configPath)) effective.set(configPath, compute(configPath, 0, new Set([configPath])));
    return effective.get(configPath)!;
  };

  /** The nearest tsconfig.json (else jsconfig.json) in `fromFile`'s directory or above. */
  const nearestConfig = (fromFile: string): string | null => {
    let dir = dirname(fromFile);
    for (;;) {
      for (const name of ['tsconfig.json', 'jsconfig.json']) {
        const p = dir ? `${dir}/${name}` : name;
        if (configs.has(p)) return p;
      }
      if (!dir) return null;
      dir = dirname(dir);
    }
  };

  return {
    resolve(fromFile, spec) {
      if (spec.startsWith('.') || spec.startsWith('/') || spec.includes('\0')) return null;
      const configPath = nearestConfig(fromFile);
      const eff = configPath ? effectiveFor(configPath) : null;
      if (!eff) return null;

      if (eff.paths) {
        let best: { prefix: string; capture: string; targets: string[] } | null = null;
        for (const [pattern, targets] of eff.paths.patterns) {
          const star = pattern.indexOf('*');
          if (star !== pattern.lastIndexOf('*')) continue; // at most one wildcard
          let capture: string;
          let prefix: string;
          if (star === -1) {
            if (pattern !== spec) continue;
            prefix = pattern;
            capture = '';
          } else {
            prefix = pattern.slice(0, star);
            const suffix = pattern.slice(star + 1);
            if (spec.length < prefix.length + suffix.length || !spec.startsWith(prefix) || !spec.endsWith(suffix)) continue;
            capture = spec.slice(prefix.length, spec.length - suffix.length);
          }
          // Longest prefix wins; an exact pattern equal to the specifier beats any wildcard.
          if (!best || prefix.length > best.prefix.length || (star === -1 && prefix.length === best.prefix.length)) {
            best = { prefix, capture, targets };
          }
        }
        if (best) {
          const root = eff.baseUrl ?? eff.paths.dir;
          for (const target of best.targets.slice(0, MAX_TARGETS_PER_PATTERN)) {
            const candidate = joinWithin(root, target.replace('*', best.capture));
            const hit = candidate === null ? null : resolveStem(candidate, known);
            if (hit) return hit;
          }
          return null;
        }
      }
      if (eff.baseUrl !== null) {
        const candidate = joinWithin(eff.baseUrl, spec);
        return candidate === null ? null : resolveStem(candidate, known);
      }
      return null;
    },
  };
}
