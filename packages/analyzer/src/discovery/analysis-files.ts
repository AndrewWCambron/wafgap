/**
 * The files sent to the LLM for one route. Pure and deterministic: the same repo and handler
 * always give the same list. Repo code is parsed, never executed (THREAT_MODEL T6).
 */
import { createImportResolver } from './aliases.js';
import { idName, parseSource, walk } from './ast.js';
import type { SourceFile } from './express.js';
import { SOURCE_EXT, dirname, joinWithin, resolveStem } from './modules.js';

/** Module specifiers a file imports (import, export … from, require, import()), in order. */
function importSpecifiers(file: SourceFile): string[] {
  const parsed = parseSource(file.path, file.content);
  if ('error' in parsed) return [];
  const out: string[] = [];
  walk(parsed.ast, (n) => {
    let spec: unknown = null;
    if ((n.type === 'ImportDeclaration' || n.type === 'ExportNamedDeclaration' || n.type === 'ExportAllDeclaration') && n.source) {
      spec = n.source.value;
    } else if (n.type === 'CallExpression' && n.arguments[0]?.type === 'StringLiteral' && (idName(n.callee) === 'require' || n.callee.type === 'Import')) {
      spec = n.arguments[0].value;
    } else if (n.type === 'ImportExpression' && n.source?.type === 'StringLiteral') {
      spec = n.source.value;
    }
    if (typeof spec === 'string' && spec && !out.includes(spec)) out.push(spec);
  });
  return out;
}

/**
 * The handler file first, then the repo files it imports directly, in import order, up to `max`
 * (the prompt's MAX_FILES). Relative imports and tsconfig/jsconfig `paths` aliases (`@/lib/db`)
 * are followed; packages are not. `files` may include tsconfig/jsconfig files: they are read for
 * aliases and never returned. Paths not in `files` are ignored.
 */
export function analysisFiles(handlerPath: string, files: readonly SourceFile[], max = 4): SourceFile[] {
  const sources = files.filter((f) => SOURCE_EXT.test(f.path));
  const byPath = new Map(sources.map((f) => [f.path, f]));
  const handler = byPath.get(handlerPath);
  if (!handler) return [];
  const known = new Set(byPath.keys());
  const aliases = createImportResolver(files, known);
  const out = [handler];
  for (const spec of importSpecifiers(handler)) {
    if (out.length >= max) break;
    let target: string | null;
    if (spec.startsWith('.')) {
      // An import that climbs past the repo root is ignored, never clamped onto another file.
      const base = joinWithin(dirname(handler.path), spec);
      target = base === null ? null : resolveStem(base, known);
    } else {
      target = aliases.resolve(handler.path, spec);
    }
    if (target && !out.some((f) => f.path === target)) out.push(byPath.get(target)!);
  }
  return out;
}
