/**
 * Static Next.js route discovery (DECISIONS #55). Parses source with @babel/parser and NEVER
 * executes it: repo code is untrusted (THREAT_MODEL T6). No I/O: callers pass file contents in.
 *
 * Next.js routes come from the file system, so the URL is computed from the file's path:
 * - App Router: `app/**\/route.{js,jsx,ts,tsx}`, one route per exported HTTP method
 *   (`export function GET`, `export const POST = …`, `export { handler as GET }`, re-exports).
 *   Next.js answers HEAD with GET when no HEAD is exported, so GET also yields HEAD.
 * - Pages Router: `pages/api/**`, a default export handles every method (`ALL`).
 *
 * An app's root is the folder holding `next.config.*` (monorepos work); its literal `basePath`
 * prefixes every route. Without a config file, the first `app`/`pages/api` folder is the router.
 * `page.tsx`, server actions and middleware rewrites are out of scope: they can't be mapped to
 * handlers without running the app.
 */
import type { RouteDef } from '../routes.js';
import { idName, lineOf, parseSource, unwrap, walk, type N } from './ast.js';
import { eligibleSources, type DiscoveryResult, type DiscoveryWarning, type SourceFile } from './express.js';
import { joinPaths } from './paths.js';

export const NEXT_CONFIG_FILE = /(^|\/)next\.config\.(js|mjs|cjs|ts|mts)$/;
/** Next.js's default `pageExtensions`. */
const ROUTE_FILE = /^route\.(js|jsx|ts|tsx)$/;
const PAGE_EXT = /\.(js|jsx|ts|tsx)$/;
const HTTP_METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS']);
const MAX_BASE_PATHS = 4;

interface AppConfig {
  /** '' for the repo root, else 'apps/web/' (trailing slash). */
  root: string;
  basePaths: string[];
}

function stringValue(n: N | null): string | null {
  const v = unwrap(n);
  if (v?.type === 'StringLiteral') return v.value;
  if (v?.type === 'TemplateLiteral' && v.expressions.length === 0) return v.quasis[0].value.cooked ?? v.quasis[0].value.raw;
  return null;
}

function keyName(p: N): string | null {
  if (p.computed) return null;
  return idName(p.key) ?? (p.key?.type === 'StringLiteral' ? (p.key.value as string) : null);
}

/** Reads `basePath` (literal values only) and flags `pageExtensions` from one next.config file. */
function readConfig(file: SourceFile, warn: (w: DiscoveryWarning) => void): AppConfig {
  const root = file.path.slice(0, file.path.lastIndexOf('/') + 1);
  const parsed = parseSource(file.path, file.content);
  if ('error' in parsed) {
    warn({ file: file.path, line: null, kind: 'parse_error', detail: parsed.error.slice(0, 200) });
    return { root, basePaths: [''] };
  }
  const basePaths = new Set<string>();
  let dynamic = false;
  walk(parsed.ast, (n) => {
    if (n.type !== 'ObjectProperty') return;
    const key = keyName(n);
    if (key === 'basePath') {
      const v = stringValue(n.value);
      if (v === null) {
        dynamic = true;
        warn({ file: file.path, line: lineOf(n), kind: 'unsupported_config', detail: 'basePath is not a string literal; routes are reported without it' });
      } else {
        basePaths.add(v);
      }
    }
    if (key === 'pageExtensions') {
      warn({ file: file.path, line: lineOf(n), kind: 'unsupported_config', detail: 'custom pageExtensions: only route/page files ending in .js, .jsx, .ts or .tsx are read' });
    }
  });
  if (dynamic || basePaths.size === 0) basePaths.add('');
  const list = [...basePaths].slice(0, MAX_BASE_PATHS);
  if (basePaths.size > MAX_BASE_PATHS) {
    warn({ file: file.path, line: null, kind: 'unsupported_config', detail: `more than ${MAX_BASE_PATHS} basePath values; the rest are ignored` });
  }
  return { root, basePaths: list };
}

type Segments = { ok: true; segs: string[] } | { ok: false; reason: 'private' | 'intercepting' | 'invalid' };

function paramName(raw: string): string {
  return /^[\w$]+$/.test(raw) ? raw : 'p';
}

/**
 * Folder names → matchRoute segments. `[id]` → `:id`; `[...slug]` → `:slug/*` (one or more);
 * `[[...slug]]` → `*` (zero or more). App Router only: `(group)` and `@slot` are dropped,
 * `_private` opts the folder out of routing, `%5Fname` is a literal `_name`.
 */
function toSegments(folders: string[], router: 'app' | 'pages'): Segments {
  const out: string[] = [];
  for (let i = 0; i < folders.length; i++) {
    const seg = folders[i]!;
    const last = i === folders.length - 1;
    if (router === 'app') {
      if (seg.startsWith('_')) return { ok: false, reason: 'private' };
      if (/^\(\.{1,3}\)/.test(seg)) return { ok: false, reason: 'intercepting' };
      if (/^\(.+\)$/.test(seg) || seg.startsWith('@')) continue;
    }
    let m: RegExpExecArray | null;
    if ((m = /^\[\[\.\.\.(.+)\]\]$/.exec(seg))) {
      if (!last) return { ok: false, reason: 'invalid' };
      out.push('*');
    } else if ((m = /^\[\.\.\.(.+)\]$/.exec(seg))) {
      if (!last) return { ok: false, reason: 'invalid' };
      out.push(`:${paramName(m[1]!)}`, '*');
    } else if ((m = /^\[(.+)\]$/.exec(seg))) {
      out.push(`:${paramName(m[1]!)}`);
    } else if (/[[\]]/.test(seg)) {
      return { ok: false, reason: 'invalid' };
    } else {
      out.push(router === 'app' ? seg.replace(/^%5F/i, '_') : seg);
    }
  }
  return { ok: true, segs: out };
}

interface Candidate {
  file: SourceFile;
  router: 'app' | 'pages';
  /** Folders under `app/` (App Router), or path segments under `pages/` minus the extension. */
  folders: string[];
  root: string;
  viaSrc: boolean;
  config: AppConfig | null;
}

/** Where `file` sits in a Next.js app, or null when it isn't a route file. */
function locate(file: SourceFile, configs: AppConfig[]): Candidate | null {
  const config = configs.find((c) => file.path.startsWith(c.root)) ?? null;
  const segs = file.path.split('/');
  const name = segs.at(-1)!;

  /** `i` is the index of the `app` or `pages` folder; `viaSrc` when it sits in `src/`. */
  const at = (i: number, viaSrc: boolean): Candidate | null => {
    const rootSegs = segs.slice(0, viaSrc ? i - 1 : i);
    const root = rootSegs.length ? `${rootSegs.join('/')}/` : '';
    if (segs[i] === 'app' && ROUTE_FILE.test(name)) {
      return { file, router: 'app', folders: segs.slice(i + 1, -1), root, viaSrc, config };
    }
    if (segs[i] === 'pages' && segs[i + 1] === 'api' && PAGE_EXT.test(name)) {
      const rest = segs.slice(i + 1);
      rest[rest.length - 1] = name.replace(PAGE_EXT, '');
      if (rest.at(-1) === 'index') rest.pop();
      return { file, router: 'pages', folders: rest, root, viaSrc, config };
    }
    return null;
  };

  if (config) {
    // Strict under a known app root: <root>/(src/)?app/… or <root>/(src/)?pages/api/….
    const base = config.root === '' ? 0 : config.root.split('/').length - 1;
    return segs[base] === 'src' ? at(base + 1, true) : at(base, false);
  }
  // No next.config.* (it's optional): the first `app` or `pages/api` folder is the router.
  for (let i = 0; i < segs.length - 1; i++) {
    if (segs[i] === 'app' || (segs[i] === 'pages' && segs[i + 1] === 'api')) return at(i, i > 0 && segs[i - 1] === 'src');
  }
  return null;
}

interface Export {
  name: string;
  line: number;
}

/** Top-level exports of a module (names and lines), plus `export * from` sources. */
function topLevelExports(ast: N): { exports: Export[]; star: string[] } {
  const exports: Export[] = [];
  const star: string[] = [];
  const body: N[] = ast.program?.body ?? [];
  for (const n of body) {
    if (n.type === 'ExportNamedDeclaration') {
      const d = n.declaration;
      if (d?.type === 'FunctionDeclaration' && d.id) exports.push({ name: d.id.name, line: lineOf(d.id) ?? 1 });
      if (d?.type === 'VariableDeclaration') {
        for (const v of d.declarations) if (idName(v.id)) exports.push({ name: v.id.name, line: lineOf(v.id) ?? 1 });
      }
      for (const s of n.specifiers ?? []) {
        if (s.type !== 'ExportSpecifier') continue;
        const name = s.exported.type === 'StringLiteral' ? s.exported.value : s.exported.name;
        exports.push({ name, line: lineOf(s) ?? 1 });
      }
    } else if (n.type === 'ExportDefaultDeclaration') {
      exports.push({ name: 'default', line: lineOf(n) ?? 1 });
    } else if (n.type === 'ExportAllDeclaration' && !n.exported) {
      star.push(String(n.source?.value ?? ''));
    } else if (n.type === 'ExpressionStatement') {
      // CommonJS: module.exports = handler
      const e = unwrap(n.expression);
      const left = e?.type === 'AssignmentExpression' ? unwrap(e.left) : null;
      if (left?.type === 'MemberExpression' && idName(left.object) === 'module' && idName(left.property) === 'exports') {
        exports.push({ name: 'default', line: lineOf(n) ?? 1 });
      }
    }
  }
  return { exports, star };
}

export function discoverNextRoutes(files: readonly SourceFile[]): DiscoveryResult {
  const warnings: DiscoveryWarning[] = [];
  const warn = (w: DiscoveryWarning) => warnings.push(w);
  const eligible = eligibleSources(files, warn);

  // Deepest root first, so a file belongs to the innermost app.
  const configs = eligible
    .filter((f) => NEXT_CONFIG_FILE.test(f.path) && !f.path.split('/').includes('node_modules'))
    .map((f) => readConfig(f, warn))
    .sort((a, b) => b.root.length - a.root.length);

  const candidates = eligible.map((f) => locate(f, configs)).filter((c): c is Candidate => c !== null);
  // Next.js ignores src/app and src/pages when app/ or pages/ sits at the app root.
  const rootRouters = new Set(candidates.filter((c) => !c.viaSrc).map((c) => c.root));

  const routes: RouteDef[] = [];
  const seen = new Set<string>();
  const add = (method: string, pattern: string, file: string, line: number) => {
    const key = `${method} ${pattern} ${file}:${line}`;
    if (seen.has(key)) return;
    seen.add(key);
    routes.push({ method, pattern, file, line, framework: 'nextjs' });
  };

  for (const c of candidates) {
    if (c.viaSrc && rootRouters.has(c.root)) continue;
    const segs = toSegments(c.folders, c.router);
    if (!segs.ok) {
      if (segs.reason !== 'private') {
        warn({ file: c.file.path, line: null, kind: 'unsupported_route', detail: segs.reason === 'intercepting' ? 'route handler inside an intercepting route folder is skipped' : 'malformed dynamic segment; route skipped' });
      }
      continue;
    }
    const parsed = parseSource(c.file.path, c.file.content);
    if ('error' in parsed) {
      warn({ file: c.file.path, line: null, kind: 'parse_error', detail: parsed.error.slice(0, 200) });
      continue;
    }
    if (parsed.recovered) {
      warn({ file: c.file.path, line: null, kind: 'parse_error', detail: `recovered from ${parsed.recovered} syntax error(s): ${parsed.firstError.slice(0, 160)}` });
    }
    const { exports, star } = topLevelExports(parsed.ast);
    for (const s of star) {
      warn({ file: c.file.path, line: null, kind: 'unsupported_route', detail: `export * from '${s.slice(0, 100)}': the HTTP methods it re-exports aren't known` });
    }

    const path = `/${segs.segs.join('/')}`;
    const patterns = (c.config?.basePaths ?? ['']).map((b) => joinPaths(b, path));

    if (c.router === 'pages') {
      const def = exports.find((e) => e.name === 'default');
      if (!def) {
        warn({ file: c.file.path, line: null, kind: 'unsupported_route', detail: 'API route has no default export' });
        continue;
      }
      for (const p of patterns) add('ALL', p, c.file.path, def.line);
      continue;
    }

    const methods = new Map<string, number>();
    for (const e of exports) if (HTTP_METHODS.has(e.name) && !methods.has(e.name)) methods.set(e.name, e.line);
    if (methods.has('GET') && !methods.has('HEAD')) methods.set('HEAD', methods.get('GET')!);
    if (methods.size === 0 && star.length === 0) {
      warn({ file: c.file.path, line: null, kind: 'unsupported_route', detail: 'route file exports no HTTP method handlers' });
    }
    for (const [method, line] of methods) for (const p of patterns) add(method, p, c.file.path, line);
  }

  routes.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.method.localeCompare(b.method) || a.pattern.localeCompare(b.pattern));
  return { routes, warnings };
}
