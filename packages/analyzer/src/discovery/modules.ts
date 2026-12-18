/**
 * Module resolution over a repo's file list (POSIX, repo-relative paths). Pure: `known` is the
 * set of files that exist; nothing outside it can ever be returned.
 */
const RESOLVE_EXTS = ['.js', '.ts', '.mjs', '.cjs', '.mts', '.cts', '.jsx', '.tsx'];
export const SOURCE_EXT = /\.(c|m)?(j|t)sx?$/;

export function dirname(p: string) {
  const i = p.lastIndexOf('/');
  return i === -1 ? '' : p.slice(0, i);
}

/** Collapses `.` and `..`; `..` at the repo root is clamped (see `joinWithin` to reject it instead). */
export function normalizePosix(p: string): string {
  const out: string[] = [];
  for (const seg of p.split('/')) {
    if (seg === '' || seg === '.') continue;
    if (seg === '..') out.pop();
    else out.push(seg);
  }
  return out.join('/');
}

/** `dir` + `rel`, normalized, or null when it climbs above the repo root or is absolute. */
export function joinWithin(dir: string, rel: string): string | null {
  if (rel.startsWith('/')) return null;
  let depth = 0;
  for (const seg of `${dir}/${rel}`.split('/')) {
    if (seg === '' || seg === '.') continue;
    depth += seg === '..' ? -1 : 1;
    if (depth < 0) return null;
  }
  return normalizePosix(`${dir}/${rel}`);
}

/** A repo path without extension (or with a `.js` one TS ESM names) → the file it means. */
export function resolveStem(base: string, known: ReadonlySet<string>): string | null {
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

/** A relative specifier seen from `fromFile`. `..` past the repo root is clamped, as Express discovery always did. */
export function resolveModule(fromFile: string, spec: string, known: ReadonlySet<string>): string | null {
  return resolveStem(normalizePosix(`${dirname(fromFile)}/${spec}`), known);
}
