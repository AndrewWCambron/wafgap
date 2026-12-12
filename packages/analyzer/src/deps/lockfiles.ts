/**
 * Pure: lockfile text → installed packages. Supports package-lock.json (v1, v2, v3),
 * pnpm-lock.yaml (v6, v9) and yarn.lock (v1 and berry). The lockfile comes from an untrusted
 * repo: size and entry caps, Maps only (no untrusted keys on plain objects), and parse problems
 * become warnings, never exceptions. pnpm and berry files are read with a line scanner, not a YAML
 * parser: they are machine-generated, and we only need package keys plus versions.
 */
export const MAX_LOCKFILE_BYTES = 25 * 1024 * 1024;
export const MAX_LOCKFILE_ENTRIES = 50_000;
export const LOCKFILE_NAMES = ['package-lock.json', 'pnpm-lock.yaml', 'yarn.lock'] as const;

export type LockfileKind = 'npm' | 'pnpm' | 'yarn-v1' | 'yarn-berry';

export interface InstalledPackage {
  name: string;
  version: string;
  /** Repo-relative path of the lockfile. */
  lockfile: string;
  /** Where it sits: node_modules paths (npm v2+), dependency chain (npm v1) or the lockfile key. */
  locations: string[];
}

export interface LockfileResult {
  kind: LockfileKind | null;
  packages: InstalledPackage[];
  warnings: string[];
}

const NAME_RE = /^(?:@[a-z0-9][\w.~-]*\/)?[a-z0-9][\w.~-]*$/i;

class Collector {
  private readonly byKey = new Map<string, InstalledPackage>();
  readonly warnings: string[] = [];
  private truncated = false;
  constructor(private readonly lockfile: string) {}

  add(name: string, version: string, location: string): void {
    if (!NAME_RE.test(name) || name.length > 214 || !version || version.length > 256) return;
    const key = `${name}\u0000${version}`;
    let p = this.byKey.get(key);
    if (!p) {
      if (this.byKey.size >= MAX_LOCKFILE_ENTRIES) {
        if (!this.truncated) this.warnings.push(`more than ${MAX_LOCKFILE_ENTRIES} packages: the rest were skipped`);
        this.truncated = true;
        return;
      }
      p = { name, version, lockfile: this.lockfile, locations: [] };
      this.byKey.set(key, p);
    }
    if (p.locations.length < 20 && !p.locations.includes(location)) p.locations.push(location);
  }

  packages(): InstalledPackage[] {
    return [...this.byKey.values()];
  }
}

/** `name@version` with an optional scope and a pnpm peer suffix `(...)`. */
function splitNameAtVersion(spec: string): [string, string] | null {
  const at = spec.indexOf('@', 1);
  if (at <= 0) return null;
  return [spec.slice(0, at), spec.slice(at + 1)];
}

/** npm alias `npm:real-name@1.2.3` → ['real-name', '1.2.3']. */
function npmAlias(version: string): [string, string] | null {
  return version.startsWith('npm:') ? splitNameAtVersion(version.slice(4)) : null;
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function parsePackageLock(content: string, c: Collector): void {
  let doc: unknown;
  try {
    doc = JSON.parse(content);
  } catch {
    c.warnings.push('package-lock.json is not valid JSON');
    return;
  }
  if (!isRecord(doc)) {
    c.warnings.push('package-lock.json is not an object');
    return;
  }
  if (isRecord(doc.packages)) {
    for (const [key, entry] of Object.entries(doc.packages)) {
      if (!isRecord(entry) || entry.link === true) continue;
      const i = key.lastIndexOf('node_modules/');
      if (i < 0) continue; // root ("") and workspace folders
      const name = typeof entry.name === 'string' ? entry.name : key.slice(i + 'node_modules/'.length);
      if (typeof entry.version === 'string') c.add(name, entry.version, key);
    }
    return;
  }
  if (isRecord(doc.dependencies)) {
    // v1: nested `dependencies`. Iterative walk with a depth cap.
    const stack: Array<[Record<string, unknown>, string, number]> = [[doc.dependencies, '', 0]];
    while (stack.length) {
      const [deps, chain, depth] = stack.pop()!;
      if (depth > 64) continue;
      for (const [key, entry] of Object.entries(deps)) {
        if (!isRecord(entry) || typeof entry.version !== 'string') continue;
        const loc = chain ? `${chain} > ${key}` : key;
        const alias = npmAlias(entry.version);
        if (alias) c.add(alias[0], alias[1], loc);
        else if (!/^(file|link|git|github|https?):/.test(entry.version)) c.add(key, entry.version, loc);
        if (isRecord(entry.dependencies)) stack.push([entry.dependencies, loc, depth + 1]);
      }
    }
    return;
  }
  c.warnings.push('package-lock.json has neither packages nor dependencies');
}

/** Top-level YAML-ish key at 2-space indent, quotes stripped, trailing ':' removed. */
function sectionKeys(lines: string[], section: string): string[] {
  const keys: string[] = [];
  let inside = false;
  for (const line of lines) {
    if (/^\S/.test(line)) {
      inside = line.trimEnd() === `${section}:`;
      continue;
    }
    if (!inside) continue;
    const m = /^ {2}(\S.*):\s*(?:\{\})?\s*$/.exec(line);
    if (m) keys.push(m[1]!.replace(/^'(.*)'$/, '$1').replace(/^"(.*)"$/, '$1'));
  }
  return keys;
}

function parsePnpmLock(content: string, c: Collector, lines: string[]): void {
  const versionLine = lines.find((l) => l.startsWith('lockfileVersion:'));
  const major = Number(/(\d+)/.exec(versionLine ?? '')?.[1]);
  if (!(major >= 6)) {
    c.warnings.push(`unsupported pnpm lockfileVersion ${versionLine?.split(':')[1]?.trim() ?? '?'} (need 6 or later)`);
    return;
  }
  for (const rawKey of sectionKeys(lines, 'packages')) {
    // v6: /name@1.2.3(peer@x)   v9: name@1.2.3   (scoped: @s/n@1.2.3)
    const key = rawKey.replace(/^\//, '').replace(/\(.*$/, '');
    const parts = splitNameAtVersion(key);
    if (!parts) continue;
    const [name, version] = parts;
    if (/^(file|link|git|https?|github):/.test(version)) continue;
    c.add(name, version, rawKey);
  }
  void content;
}

/** Entry headers: lines at column 0 ending with ':' (not comments, not __metadata). */
function yarnEntries(lines: string[]): Array<{ header: string; body: string[] }> {
  const out: Array<{ header: string; body: string[] }> = [];
  let cur: { header: string; body: string[] } | null = null;
  for (const line of lines) {
    if (line === '' || line.startsWith('#')) continue;
    if (/^\S.*:$/.test(line)) {
      cur = { header: line.slice(0, -1), body: [] };
      out.push(cur);
    } else if (cur && line.startsWith('  ') && !line.startsWith('    ')) {
      cur.body.push(line.trim());
    }
  }
  return out;
}

function unquote(s: string): string {
  return s.trim().replace(/^"(.*)"$/, '$1');
}

function parseYarnLock(c: Collector, lines: string[], berry: boolean): void {
  for (const { header, body } of yarnEntries(lines)) {
    if (header === '__metadata') continue;
    if (berry) {
      const resolution = body.find((l) => l.startsWith('resolution:'));
      const version = body.find((l) => l.startsWith('version:'));
      if (!resolution || !version) continue;
      // resolution: "name@npm:1.2.3"; skip workspace:, patch:, link:, portal:, file: ...
      const parts = splitNameAtVersion(unquote(resolution.slice('resolution:'.length)));
      if (!parts || !parts[1].startsWith('npm:')) continue;
      c.add(parts[0], unquote(version.slice('version:'.length)), header);
    } else {
      const version = body.find((l) => l.startsWith('version '));
      if (!version) continue;
      // header: "a@^1", "a@1.2" (all the same package); alias: "rr6@npm:react-router@6.0.0"
      const first = unquote(header.split(/,\s*/)[0]!);
      const parts = splitNameAtVersion(first);
      if (!parts) continue;
      const alias = parts[1].startsWith('npm:') ? splitNameAtVersion(parts[1].slice(4)) : null;
      const name = alias ? alias[0] : parts[0];
      if (/^(file|link|git|github|https?):/.test(parts[1])) continue;
      c.add(name, unquote(version.slice('version '.length)), header);
    }
  }
}

/** Parse one lockfile; `path` is repo-relative and its basename picks the format. */
export function parseLockfile(path: string, content: string): LockfileResult {
  const c = new Collector(path);
  const base = path.split('/').pop();
  if (content.length > MAX_LOCKFILE_BYTES) {
    return { kind: null, packages: [], warnings: [`${path}: larger than ${MAX_LOCKFILE_BYTES} bytes, skipped`] };
  }
  let kind: LockfileKind | null = null;
  const lines = () => content.split(/\r?\n/);
  if (base === 'package-lock.json' || base === 'npm-shrinkwrap.json') {
    kind = 'npm';
    parsePackageLock(content, c);
  } else if (base === 'pnpm-lock.yaml') {
    kind = 'pnpm';
    parsePnpmLock(content, c, lines());
  } else if (base === 'yarn.lock') {
    const l = lines();
    const berry = l.some((x) => x === '__metadata:');
    kind = berry ? 'yarn-berry' : 'yarn-v1';
    parseYarnLock(c, l, berry);
  } else {
    c.warnings.push('not a supported lockfile name');
  }
  return { kind, packages: c.packages(), warnings: c.warnings.map((w) => (w.startsWith(path) ? w : `${path}: ${w}`)) };
}
