/**
 * The one route-discovery entry point (DECISIONS #56): runs every framework's discoverer on the
 * same files, merges the routes (each tagged with its `framework`) and the warnings. Nothing to
 * configure per project, and repos mixing frameworks are covered.
 */
import type { RouteDef } from '../routes.js';
import { discoverExpressRoutes, type DiscoveryResult, type DiscoveryWarning, type SourceFile } from './express.js';
import { discoverNextRoutes } from './nextjs.js';

export function discoverRoutes(files: readonly SourceFile[]): DiscoveryResult {
  const routes: RouteDef[] = [];
  const warnings: DiscoveryWarning[] = [];
  const seenWarnings = new Set<string>();
  for (const result of [discoverExpressRoutes(files), discoverNextRoutes(files)]) {
    routes.push(...result.routes);
    // Both discoverers report the same skipped files and parse errors: keep one of each.
    for (const w of result.warnings) {
      const key = `${w.kind} ${w.file}:${w.line} ${w.detail}`;
      if (seenWarnings.has(key)) continue;
      seenWarnings.add(key);
      warnings.push(w);
    }
  }
  routes.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.method.localeCompare(b.method) || a.pattern.localeCompare(b.pattern));
  return { routes, warnings };
}
