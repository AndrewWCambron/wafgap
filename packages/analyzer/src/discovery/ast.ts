/**
 * Shared Babel AST helpers for static route discovery. Repo code is untrusted (THREAT_MODEL T6):
 * it is parsed, never executed. No I/O.
 */
import { parse } from '@babel/parser';

// Minimal AST typing: discovery only reads a handful of node shapes.
export interface N {
  type: string;
  loc?: { start: { line: number } };
  [key: string]: any;
}
export const isNode = (v: unknown): v is N => !!v && typeof v === 'object' && typeof (v as N).type === 'string';
const SKIP_KEYS = new Set(['loc', 'start', 'end', 'range', 'extra', 'leadingComments', 'trailingComments', 'innerComments', 'errors', 'tokens', 'comments']);

/** Iterative pre-order walk: our own traversal can't overflow the stack on deep nesting. */
export function walk(root: N, visit: (n: N) => void) {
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
export function unwrap(n: N | null | undefined): N | null {
  let cur = n ?? null;
  while (cur && ['TSAsExpression', 'TSNonNullExpression', 'TSSatisfiesExpression', 'ParenthesizedExpression', 'TSTypeAssertion'].includes(cur.type)) {
    cur = cur.expression;
  }
  return cur;
}

export const lineOf = (n: N | null | undefined) => n?.loc?.start.line ?? null;
export const idName = (n: N | null | undefined) => (n && n.type === 'Identifier' ? (n.name as string) : null);
export const propName = (m: N) => (!m.computed && m.property?.type === 'Identifier' ? (m.property.name as string) : null);

export function parserPlugins(path: string): any[] {
  if (/\.(c|m)?ts$/.test(path)) return ['typescript'];
  if (/\.tsx$/.test(path)) return ['typescript', 'jsx'];
  return ['jsx'];
}

/**
 * Parses with error recovery. Returns the AST (plus how many syntax errors were recovered from
 * and the first message), or the reason parsing failed (including RangeError from pathological
 * nesting): callers report it, never crash.
 */
export function parseSource(path: string, content: string): { ast: N; recovered: number; firstError: string } | { error: string } {
  try {
    const ast = parse(content, { sourceType: 'unambiguous', errorRecovery: true, plugins: parserPlugins(path) }) as unknown as N;
    const errs = (ast.errors as { message?: string }[] | undefined) ?? [];
    return { ast, recovered: errs.length, firstError: String(errs[0]?.message ?? '') };
  } catch (err) {
    return { error: err instanceof Error ? err.message : 'parse failed' };
  }
}
