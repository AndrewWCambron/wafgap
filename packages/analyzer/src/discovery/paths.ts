/**
 * Express path strings → patterns `matchRoute` understands (`/static`, `/:param`, `/*`).
 * Pure. Handles Express 4 and Express 5 syntax.
 */

/** Optional parts can multiply variants: cap them. */
export const MAX_PATH_VARIANTS = 8;

export type NormalizedPath = { ok: true; patterns: string[] } | { ok: false; reason: 'regex_path' | 'too_many_variants' };

/** '/api' + '/users' → '/api/users'; '/api' + '/' → '/api'; '' + '' → '/'. */
export function joinPaths(prefix: string, path: string): string {
  const joined = `${prefix}/${path}`.replace(/\/{2,}/g, '/');
  return tidy(joined);
}

function tidy(p: string): string {
  let out = p.startsWith('/') ? p : `/${p}`;
  out = out.replace(/\/{2,}/g, '/');
  if (out.length > 1 && out.endsWith('/')) out = out.slice(0, -1);
  return out;
}

/** Express 5 optional groups: '/a{/:b}' → ['/a/:b', '/a']. Innermost group first. */
function expandBraces(p: string): string[] | null {
  const variants = [p];
  const done: string[] = [];
  while (variants.length) {
    const v = variants.pop()!;
    const m = /\{([^{}]*)\}/.exec(v);
    if (!m) {
      done.push(v);
    } else {
      const before = v.slice(0, m.index);
      const after = v.slice(m.index + m[0].length);
      variants.push(before + m[1] + after, before + after);
    }
    if (done.length + variants.length > MAX_PATH_VARIANTS) return null;
  }
  return done;
}

/** Express 4 optional params: '/users/:id?' → ['/users/:id', '/users']. */
function expandOptionalParams(p: string): string[] | null {
  const segs = p.split('/');
  let variants: string[][] = [[]];
  for (const seg of segs) {
    const optional = /^:[\w$]+\?$/.test(seg);
    const s = optional ? seg.slice(0, -1) : seg;
    variants = optional ? variants.flatMap((v) => [[...v, s], v]) : variants.map((v) => [...v, s]);
    if (variants.length > MAX_PATH_VARIANTS) return null;
  }
  return variants.map((v) => v.join('/'));
}

function normalizeSegment(seg: string): string {
  if (seg.includes('*')) return '*'; // '*', '*splat', '{*splat}' remnants, 'file*'
  if (seg.startsWith(':')) return seg.replace(/^:"[^"]*"/, ':p');
  return seg;
}

export function normalizeExpressPath(raw: string): NormalizedPath {
  // Express 4 inline param regex: '/users/:id(\\d+)' → '/users/:id'.
  const path = raw.replace(/:([\w$]+)\([^)]*\)/g, ':$1');

  const braced = expandBraces(path);
  if (!braced) return { ok: false, reason: 'too_many_variants' };

  const patterns = new Set<string>();
  for (const b of braced) {
    const expanded = expandOptionalParams(b);
    if (!expanded) return { ok: false, reason: 'too_many_variants' };
    for (const e of expanded) {
      // Anything regex-like left over can't be represented: skip rather than guess.
      if (/[()[\]?+!]/.test(e)) return { ok: false, reason: 'regex_path' };
      patterns.add(tidy(e.split('/').map(normalizeSegment).join('/')));
    }
    if (patterns.size > MAX_PATH_VARIANTS) return { ok: false, reason: 'too_many_variants' };
  }
  return { ok: true, patterns: [...patterns] };
}
