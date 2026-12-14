/**
 * Static Express route discovery. Parses source with @babel/parser and NEVER executes it:
 * repo code is untrusted (THREAT_MODEL T6). No I/O: callers pass file contents in.
 *
 * Finds app.METHOD / router.METHOD / .route(p).METHOD registrations on variables bound to
 * express() / express.Router() / Router(), follows app.use(prefix, router) mounts across files
 * (CommonJS and ESM), and returns full mounted patterns for matchRoute.
 */
import { parse } from '@babel/parser';
import type { RouteDef } from '../routes.js';
import { joinPaths, normalizeExpressPath } from './paths.js';

export interface SourceFile {
  /** Repo-relative POSIX path, e.g. 'src/routes/users.js'. */
  path: string;
  content: string;
}

export type DiscoveryWarningKind =
  | 'dynamic_path'
  | 'regex_path'
  | 'unresolved_import'
  | 'unmounted_router'
  | 'untracked_receiver'
  | 'parse_error'
  | 'skipped_file';

export interface DiscoveryWarning {
  file: string;
  line: number | null;
  kind: DiscoveryWarningKind;
  detail: string;
}

export interface DiscoveryResult {
  routes: RouteDef[];
  warnings: DiscoveryWarning[];
}

export const MAX_DISCOVERY_FILE_BYTES = 1024 * 1024;
export const MAX_DISCOVERY_FILES = 2000;
const MAX_MOUNT_DEPTH = 20;
const MAX_PREFIXES_PER_ROUTER = 16;

const SOURCE_EXT = /\.(c|m)?(j|t)sx?$/;
const ROUTE_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'options', 'head', 'all']);
/** Untracked receivers we still trust when the call looks like a route (e.g. `(app) => app.get(...)`). */
const FALLBACK_RECEIVER = /^(app|router|[A-Za-z_$][\w$]*Router)$/;
const RESOLVE_EXTS = ['.js', '.ts', '.mjs', '.cjs', '.mts', '.cts', '.jsx', '.tsx'];

// --- minimal AST typing: we only read a handful of node shapes ---------------------------
interface N {
  type: string;
  loc?: { start: { line: number } };
  [key: string]: any;
}
const isNode = (v: unknown): v is N => !!v && typeof v === 'object' && typeof (v as N).type === 'string';
const SKIP_KEYS = new Set(['loc', 'start', 'end', 'range', 'extra', 'leadingComments', 'trailingComments', 'innerComments', 'errors', 'tokens', 'comments']);

/** Iterative pre-order walk: our own traversal can't overflow the stack on deep nesting. */
function walk(root: N, visit: (n: N) => void) {
  const stack: N[] = [root];
  while (stack.length) {
    const n = stack.pop()!;
    visit(n);
    for (const key of Object.keys(n)) {
      if (SKIP_KEYS.has(key)) continue;
      const v = n[key];
      if (Array.isArray(v)) {
        for (let i = v.length - 1; i >= 0; i--) if (isNode(v[i])) stack.push(v[i]);
      } else if (isNode(v)) {
        stack.push(v);
      }
    }
  }
}

/** Strips TS-only wrappers: `express() as Express`, `router!`, `x satisfies T`. */
function unwrap(n: N | null | undefined): N | null {
  let cur = n ?? null;
  while (cur && ['TSAsExpression', 'TSNonNullExpression', 'TSSatisfiesExpression', 'ParenthesizedExpression', 'TSTypeAssertion'].includes(cur.type)) {
    cur = cur.expression;
  }
  return cur;
}

const lineOf = (n: N | null | undefined) => n?.loc?.start.line ?? null;
const idName = (n: N | null | undefined) => (n && n.type === 'Identifier' ? (n.name as string) : null);
const propName = (m: N) => (!m.computed && m.property?.type === 'Identifier' ? (m.property.name as string) : null);

/** Static string(s) of a path argument, or why it isn't static. */
function staticPaths(n: N | null): { paths: string[] } | { problem: 'dynamic_path' | 'regex_path' } {
  const a = unwrap(n);
  if (!a) return { problem: 'dynamic_path' };
  if (a.type === 'StringLiteral') return { paths: [a.value] };
  if (a.type === 'TemplateLiteral' && a.expressions.length === 0) return { paths: [a.quasis[0].value.cooked ?? a.quasis[0].value.raw] };
  if (a.type === 'RegExpLiteral') return { problem: 'regex_path' };
  if (a.type === 'ArrayExpression') {
    const out: string[] = [];
    for (const el of a.elements) {
      const r = staticPaths(el);
      if ('problem' in r) return r;
      out.push(...r.paths);
    }
    return { paths: out };
  }
  return { problem: 'dynamic_path' };
}

function requireSpecifier(n: N | null): string | null {
  const c = unwrap(n);
  if (c?.type === 'CallExpression' && idName(c.callee) === 'require' && c.arguments[0]?.type === 'StringLiteral') {
    return c.arguments[0].value;
  }
  return null;
}

// --- per-file facts ------------------------------------------------------------------------
type ObjKind = 'app' | 'router' | 'untracked';
type Ref =
  | { kind: 'local'; name: string }
  | { kind: 'import'; module: string; imported: string };

interface Registration {
  owner: Ref;
  method: string;
  paths: string[];
  line: number | null;
}
interface Mount {
  owner: Ref;
  prefixes: string[];
  child: Ref;
  line: number | null;
}
interface FileFacts {
  path: string;
  objects: Map<string, ObjKind>;
  imports: Map<string, { module: string; imported: string }>;
  exports: Map<string, string>;
  registrations: Registration[];
  mounts: Mount[];
}

const DEFAULT_EXPORT_LOCAL = '__default_export__';

export function parserPlugins(path: string): any[] {
  if (/\.(c|m)?ts$/.test(path)) return ['typescript'];
  if (/\.tsx$/.test(path)) return ['typescript', 'jsx'];
  return ['jsx'];
}

function analyzeFile(file: SourceFile, warn: (w: DiscoveryWarning) => void): FileFacts | null {
  let ast: N;
  try {
    ast = parse(file.content, {
      sourceType: 'unambiguous',
      errorRecovery: true,
      plugins: parserPlugins(file.path),
    }) as unknown as N;
  } catch (err) {
    // Includes RangeError from pathological nesting: report, don't crash.
    warn({ file: file.path, line: null, kind: 'parse_error', detail: err instanceof Error ? err.message.slice(0, 200) : 'parse failed' });
    return null;
  }
  const recovered = (ast as N).errors as { message?: string }[] | undefined;
  if (recovered?.length) {
    warn({ file: file.path, line: null, kind: 'parse_error', detail: `recovered from ${recovered.length} syntax error(s): ${String(recovered[0]?.message ?? '').slice(0, 160)}` });
  }

  const facts: FileFacts = {
    path: file.path,
    objects: new Map(),
    imports: new Map(),
    exports: new Map(),
    registrations: [],
    mounts: [],
  };
  const expressNames = new Set<string>();
  const routerFactories = new Set<string>();

  // Pass 1: bindings to the express module, router factories and relative imports.
  walk(ast, (n) => {
    if (n.type === 'ImportDeclaration') {
      const src: string = n.source.value;
      for (const s of n.specifiers) {
        const local: string = s.local.name;
        if (src === 'express') {
          if (s.type === 'ImportDefaultSpecifier' || s.type === 'ImportNamespaceSpecifier') expressNames.add(local);
          else if (s.type === 'ImportSpecifier' && (s.imported.name ?? s.imported.value) === 'Router') routerFactories.add(local);
        } else if (src.startsWith('.')) {
          if (s.type === 'ImportDefaultSpecifier') facts.imports.set(local, { module: src, imported: 'default' });
          else if (s.type === 'ImportSpecifier') facts.imports.set(local, { module: src, imported: s.imported.name ?? s.imported.value });
        }
      }
    }
    if (n.type === 'VariableDeclarator') {
      const init = unwrap(n.init);
      const spec = requireSpecifier(init);
      if (spec === 'express') {
        if (n.id.type === 'Identifier') expressNames.add(n.id.name);
        if (n.id.type === 'ObjectPattern') {
          for (const p of n.id.properties) {
            if (p.type === 'ObjectProperty' && idName(p.key) === 'Router' && idName(p.value)) routerFactories.add(p.value.name);
          }
        }
      } else if (spec?.startsWith('.')) {
        if (n.id.type === 'Identifier') facts.imports.set(n.id.name, { module: spec, imported: 'default' });
        if (n.id.type === 'ObjectPattern') {
          for (const p of n.id.properties) {
            if (p.type === 'ObjectProperty' && idName(p.key) && idName(p.value)) {
              facts.imports.set(p.value.name, { module: spec, imported: p.key.name });
            }
          }
        }
      } else if (init?.type === 'MemberExpression' && n.id.type === 'Identifier') {
        const s = requireSpecifier(init.object);
        const prop = propName(init);
        if (s === 'express' && prop === 'Router') routerFactories.add(n.id.name);
        else if (s?.startsWith('.') && prop) facts.imports.set(n.id.name, { module: s, imported: prop });
        else if (idName(init.object) && expressNames.has(init.object.name) && prop === 'Router') routerFactories.add(n.id.name);
      }
    }
  });

  const creationKind = (e: N | null): ObjKind | null => {
    const c = unwrap(e);
    if (!c || (c.type !== 'CallExpression' && c.type !== 'NewExpression')) return null;
    const callee = unwrap(c.callee);
    if (!callee) return null;
    const name = idName(callee);
    if (name && expressNames.has(name)) return 'app';
    if (name && routerFactories.has(name)) return 'router';
    if (callee.type === 'MemberExpression' && propName(callee) === 'Router') {
      const obj = idName(callee.object);
      if ((obj && expressNames.has(obj)) || requireSpecifier(callee.object) === 'express') return 'router';
    }
    if (requireSpecifier(callee) === 'express') return 'app'; // require('express')()
    return null;
  };

  // Pass 2: app/router variables and exports.
  const setExport = (exported: string, value: N | null) => {
    const v = unwrap(value);
    const name = idName(v);
    if (name) {
      facts.exports.set(exported, name);
      return;
    }
    const kind = creationKind(v);
    if (kind) {
      const local = exported === 'default' ? DEFAULT_EXPORT_LOCAL : exported;
      facts.objects.set(local, kind);
      facts.exports.set(exported, local);
    }
  };
  walk(ast, (n) => {
    if (n.type === 'VariableDeclarator' && n.id.type === 'Identifier') {
      const kind = creationKind(n.init);
      if (kind) facts.objects.set(n.id.name, kind);
    }
    if (n.type === 'AssignmentExpression' && n.operator === '=') {
      const left = unwrap(n.left);
      if (idName(left)) {
        const kind = creationKind(n.right);
        if (kind) facts.objects.set(left!.name, kind);
      }
      if (left?.type === 'MemberExpression') {
        const obj = unwrap(left.object);
        const prop = propName(left);
        // module.exports = X
        if (idName(obj) === 'module' && prop === 'exports') {
          const right = unwrap(n.right);
          if (right?.type === 'ObjectExpression') {
            for (const p of right.properties) {
              if (p.type === 'ObjectProperty' && idName(p.key)) setExport(p.key.name, p.value);
            }
          } else {
            setExport('default', right);
          }
        }
        // exports.x = X / module.exports.x = X
        const isExportsObj = idName(obj) === 'exports' || (obj?.type === 'MemberExpression' && idName(obj.object) === 'module' && propName(obj) === 'exports');
        if (isExportsObj && prop) setExport(prop, n.right);
      }
    }
    if (n.type === 'ExportDefaultDeclaration') setExport('default', n.declaration);
    if (n.type === 'ExportNamedDeclaration') {
      if (n.declaration?.type === 'VariableDeclaration') {
        for (const d of n.declaration.declarations) if (idName(d.id)) facts.exports.set(d.id.name, d.id.name);
      }
      for (const s of n.specifiers ?? []) {
        if (s.type === 'ExportSpecifier') facts.exports.set(s.exported.name ?? s.exported.value, s.local.name);
      }
    }
  });

  // Pass 3: registrations and mounts.
  const fallbackWarned = new Set<string>();
  const receiverRef = (receiver: N | null, looksLikeRoute: boolean): Ref | null => {
    const r = unwrap(receiver);
    const name = idName(r);
    if (!name) return null;
    if (facts.objects.has(name)) return { kind: 'local', name };
    const imp = facts.imports.get(name);
    if (imp) return { kind: 'import', ...imp };
    if (looksLikeRoute && FALLBACK_RECEIVER.test(name)) {
      facts.objects.set(name, 'untracked');
      if (!fallbackWarned.has(name)) {
        fallbackWarned.add(name);
        warn({ file: file.path, line: lineOf(r), kind: 'untracked_receiver', detail: `'${name}' isn't bound to express() or Router() in this file; its mount prefix is unknown` });
      }
      return { kind: 'local', name };
    }
    return null;
  };

  const childRef = (arg: N): Ref | null => {
    const a = unwrap(arg);
    if (!a) return null;
    const name = idName(a);
    if (name) {
      if (facts.objects.has(name)) return { kind: 'local', name };
      const imp = facts.imports.get(name);
      if (imp) return { kind: 'import', ...imp };
      return null;
    }
    const spec = requireSpecifier(a);
    if (spec?.startsWith('.')) return { kind: 'import', module: spec, imported: 'default' };
    if (a.type === 'MemberExpression') {
      const s = requireSpecifier(a.object);
      const prop = propName(a);
      if (s?.startsWith('.') && prop) return { kind: 'import', module: s, imported: prop };
    }
    return null;
  };

  walk(ast, (n) => {
    if (n.type !== 'CallExpression') return;
    const callee = unwrap(n.callee);
    if (callee?.type !== 'MemberExpression') return;
    const method = propName(callee);
    if (!method || (!ROUTE_METHODS.has(method) && method !== 'use')) return;
    const line = lineOf(callee.property);

    // Unwind chains: app.get(...).post(...), app.route('/x').get(...).post(...).
    let base = unwrap(callee.object);
    let routePathArg: N | null = null;
    while (base?.type === 'CallExpression') {
      const inner = unwrap(base.callee);
      if (inner?.type !== 'MemberExpression') break;
      const innerName = propName(inner);
      if (innerName === 'route') {
        routePathArg = base.arguments[0] ?? null;
        base = unwrap(inner.object);
        // A route() chain may itself hang off a method chain: keep unwinding.
        while (base?.type === 'CallExpression' && unwrap(base.callee)?.type === 'MemberExpression' && ROUTE_METHODS.has(propName(unwrap(base.callee)!) ?? '')) {
          base = unwrap(unwrap(base.callee)!.object);
        }
        break;
      }
      if (!innerName || (!ROUTE_METHODS.has(innerName) && innerName !== 'use')) break;
      base = unwrap(inner.object);
    }

    const args: N[] = n.arguments;
    if (method === 'use') {
      if (routePathArg) return; // route().use doesn't exist in Express
      const first = unwrap(args[0]);
      const owner = receiverRef(base, false);
      if (!owner) return;
      let prefixes = [''];
      let rest = args;
      if (first && (first.type === 'StringLiteral' || first.type === 'TemplateLiteral' || first.type === 'ArrayExpression' || first.type === 'RegExpLiteral')) {
        const p = staticPaths(first);
        if ('problem' in p) {
          warn({ file: file.path, line, kind: p.problem, detail: 'app.use() prefix is not a static string; mounted routes under it are skipped' });
          return;
        }
        prefixes = p.paths;
        rest = args.slice(1);
      } else if (first && args.length > 1 && !childRef(first) && first.type !== 'FunctionExpression' && first.type !== 'ArrowFunctionExpression' && first.type !== 'CallExpression') {
        warn({ file: file.path, line, kind: 'dynamic_path', detail: 'app.use() prefix is not a static string; mounted routes under it are skipped' });
        return;
      }
      for (const a of rest) {
        const child = childRef(a);
        if (child) facts.mounts.push({ owner, prefixes, child, line });
      }
      return;
    }

    // Route registration.
    const pathArg = routePathArg ?? args[0] ?? null;
    const looksLikeRoute = (() => {
      const p = staticPaths(pathArg);
      return 'paths' in p && p.paths.every((x) => x.startsWith('/')) && (routePathArg ? args.length >= 1 : args.length >= 2);
    })();
    const owner = receiverRef(base, looksLikeRoute);
    if (!owner) return;
    if (!routePathArg && args.length < 2) return; // app.get('setting') is a settings read, not a route
    const p = staticPaths(pathArg);
    if ('problem' in p) {
      warn({ file: file.path, line, kind: p.problem, detail: `${method.toUpperCase()} route path is not a static string` });
      return;
    }
    facts.registrations.push({ owner, method: method === 'all' ? 'ALL' : method.toUpperCase(), paths: p.paths, line });
  });

  return facts;
}

// --- cross-file resolution ------------------------------------------------------------------
function dirname(p: string) {
  const i = p.lastIndexOf('/');
  return i === -1 ? '' : p.slice(0, i);
}

function normalizePosix(p: string): string {
  const out: string[] = [];
  for (const seg of p.split('/')) {
    if (seg === '' || seg === '.') continue;
    if (seg === '..') out.pop();
    else out.push(seg);
  }
  return out.join('/');
}

function resolveModule(fromFile: string, spec: string, known: Set<string>): string | null {
  const base = normalizePosix(`${dirname(fromFile)}/${spec}`);
  const stems = [base];
  // TS ESM imports name the emitted file: './users.js' → users.ts
  const m = /\.(c|m)?js$/.exec(base);
  if (m) stems.push(base.slice(0, -m[0].length));
  for (const stem of stems) {
    if (known.has(stem)) return stem;
    for (const ext of RESOLVE_EXTS) if (known.has(stem + ext)) return stem + ext;
    for (const ext of RESOLVE_EXTS) if (known.has(`${stem}/index${ext}`)) return `${stem}/index${ext}`;
  }
  return null;
}

export function discoverExpressRoutes(files: readonly SourceFile[]): DiscoveryResult {
  const warnings: DiscoveryWarning[] = [];
  const warn = (w: DiscoveryWarning) => warnings.push(w);

  const eligible: SourceFile[] = [];
  let overLimit = 0;
  for (const f of files) {
    if (!SOURCE_EXT.test(f.path) || /\.d\.(c|m)?ts$/.test(f.path)) continue;
    if (f.path.split('/').includes('node_modules')) continue;
    if (Buffer.byteLength(f.content, 'utf8') > MAX_DISCOVERY_FILE_BYTES) {
      warn({ file: f.path, line: null, kind: 'skipped_file', detail: `larger than ${MAX_DISCOVERY_FILE_BYTES} bytes` });
      continue;
    }
    if (eligible.length >= MAX_DISCOVERY_FILES) {
      overLimit++;
      continue;
    }
    eligible.push(f);
  }
  if (overLimit) warn({ file: '(repo)', line: null, kind: 'skipped_file', detail: `${overLimit} files beyond the ${MAX_DISCOVERY_FILES}-file limit` });

  const facts = new Map<string, FileFacts>();
  for (const f of eligible) {
    const ff = analyzeFile(f, warn);
    if (ff) facts.set(f.path, ff);
  }
  const known = new Set(facts.keys());

  // Resolve a Ref (seen from `file`) to a global object id `${file}#${local}`.
  const resolve = (file: string, ref: Ref, line: number | null, seen = 0): string | null => {
    const ff = facts.get(file);
    if (!ff || seen > MAX_MOUNT_DEPTH) return null;
    if (ref.kind === 'local') return ff.objects.has(ref.name) ? `${file}#${ref.name}` : null;
    const target = resolveModule(file, ref.module, known);
    if (!target) {
      warn({ file, line, kind: 'unresolved_import', detail: `can't resolve '${ref.module}'` });
      return null;
    }
    const tf = facts.get(target)!;
    const local = tf.exports.get(ref.imported);
    if (!local) return null;
    if (tf.objects.has(local)) return `${target}#${local}`;
    const reexport = tf.imports.get(local);
    return reexport ? resolve(target, { kind: 'import', ...reexport }, line, seen + 1) : null;
  };

  const kinds = new Map<string, ObjKind>();
  for (const ff of facts.values()) for (const [name, kind] of ff.objects) kinds.set(`${ff.path}#${name}`, kind);

  const edges = new Map<string, { child: string; prefix: string }[]>();
  const hasParent = new Set<string>();
  for (const ff of facts.values()) {
    for (const m of ff.mounts) {
      const owner = resolve(ff.path, m.owner, m.line);
      const child = resolve(ff.path, m.child, m.line);
      if (!owner || !child) continue;
      for (const prefix of m.prefixes) {
        const list = edges.get(owner) ?? [];
        list.push({ child, prefix });
        edges.set(owner, list);
      }
      hasParent.add(child);
    }
  }

  // Every object's mount prefixes: DFS from roots (apps, untracked receivers, unmounted routers).
  const prefixes = new Map<string, Set<string>>();
  const visit = (obj: string, prefix: string, path: Set<string>) => {
    const set = prefixes.get(obj) ?? new Set<string>();
    if (set.size >= MAX_PREFIXES_PER_ROUTER || set.has(prefix)) return;
    set.add(prefix);
    prefixes.set(obj, set);
    if (path.size >= MAX_MOUNT_DEPTH) return;
    for (const e of edges.get(obj) ?? []) {
      if (path.has(e.child)) continue; // mount cycle
      visit(e.child, joinPaths(prefix, e.prefix), new Set([...path, e.child]));
    }
  };
  for (const [obj, kind] of kinds) {
    if (kind === 'app' || kind === 'untracked' || !hasParent.has(obj)) visit(obj, '', new Set([obj]));
  }

  const routes: RouteDef[] = [];
  const seen = new Set<string>();
  const warnedUnmounted = new Set<string>();
  for (const ff of facts.values()) {
    for (const r of ff.registrations) {
      const owner = resolve(ff.path, r.owner, r.line);
      if (!owner) continue;
      if (kinds.get(owner) === 'router' && !hasParent.has(owner) && !warnedUnmounted.has(owner)) {
        warnedUnmounted.add(owner);
        warn({ file: ff.path, line: r.line, kind: 'unmounted_router', detail: 'router is never mounted with app.use(); routes are reported without a prefix' });
      }
      for (const prefix of prefixes.get(owner) ?? ['']) {
        for (const raw of r.paths) {
          const norm = normalizeExpressPath(joinPaths(prefix, raw));
          if (!norm.ok) {
            warn({ file: ff.path, line: r.line, kind: 'regex_path', detail: `can't represent '${raw}' (${norm.reason})` });
            continue;
          }
          for (const pattern of norm.patterns) {
            const key = `${r.method} ${pattern} ${ff.path}:${r.line}`;
            if (seen.has(key)) continue;
            seen.add(key);
            routes.push({ method: r.method, pattern, file: ff.path, line: r.line ?? 1 });
          }
        }
      }
    }
  }
  routes.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.pattern.localeCompare(b.pattern));
  return { routes, warnings };
}

// --- files for one analysis ------------------------------------------------------------------
/** Relative module specifiers a file imports (import, export … from, require, import()). */
function relativeSpecifiers(file: SourceFile): string[] {
  let ast: N;
  try {
    ast = parse(file.content, { sourceType: 'unambiguous', errorRecovery: true, plugins: parserPlugins(file.path) }) as unknown as N;
  } catch {
    return [];
  }
  const out: string[] = [];
  walk(ast, (n) => {
    let spec: string | null = null;
    if ((n.type === 'ImportDeclaration' || n.type === 'ExportNamedDeclaration' || n.type === 'ExportAllDeclaration') && n.source) {
      spec = n.source.value;
    } else if (n.type === 'CallExpression' && n.arguments[0]?.type === 'StringLiteral' && (idName(n.callee) === 'require' || n.callee.type === 'Import')) {
      spec = n.arguments[0].value;
    } else if (n.type === 'ImportExpression' && n.source?.type === 'StringLiteral') {
      spec = n.source.value;
    }
    if (typeof spec === 'string' && spec.startsWith('.') && !out.includes(spec)) out.push(spec);
  });
  return out;
}

/** normalizePosix clamps '..' at the repo root; an import that climbs past it is ignored. */
function climbsAboveRoot(fromFile: string, spec: string): boolean {
  let depth = 0;
  for (const seg of `${dirname(fromFile)}/${spec}`.split('/')) {
    if (seg === '' || seg === '.') continue;
    depth += seg === '..' ? -1 : 1;
    if (depth < 0) return true;
  }
  return false;
}

/**
 * The files sent to the LLM for one route: the handler file first, then the local files it
 * imports directly, in import order, up to `max` (the prompt's MAX_FILES). Deterministic: the
 * same repo and handler always give the same list. Paths not in `files` are ignored.
 */
export function analysisFiles(handlerPath: string, files: readonly SourceFile[], max = 4): SourceFile[] {
  const byPath = new Map(files.map((f) => [f.path, f]));
  const handler = byPath.get(handlerPath);
  if (!handler) return [];
  const known = new Set(byPath.keys());
  const out = [handler];
  for (const spec of relativeSpecifiers(handler)) {
    if (out.length >= max) break;
    if (climbsAboveRoot(handler.path, spec)) continue;
    const target = resolveModule(handler.path, spec, known);
    if (target && !out.some((f) => f.path === target)) out.push(byPath.get(target)!);
  }
  return out;
}
