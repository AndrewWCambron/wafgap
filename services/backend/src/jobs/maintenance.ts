/** tick and prune: the two scheduled jobs. */
import type { Database } from '../db/client.js';
import { listDueProjects, pruneEventsBatch } from '../db/maintenance.js';
import { pruneAnalysisUsage } from '../db/analysisUsage.js';
import { pruneStripeEvents } from '../db/billing.js';
import type { JobQueue } from './queue.js';

export async function tick(deps: { db: Database; queue: JobQueue; now: () => Date }): Promise<number> {
  const ids = await listDueProjects(deps.db, deps.now());
  for (const projectId of ids) await deps.queue.enqueue({ type: 'poll_project', projectId });
  return ids.length;
}

/**
 * Deletes old events in batches until done or out of time (well under the worker timeout), and
 * Stripe webhook event ids and daily analysis counts past their retention (few rows: one statement each).
 */
export async function prune(deps: { db: Database; now: () => Date; budgetMs?: number; batch?: number }): Promise<number> {
  await pruneStripeEvents(deps.db, deps.now());
  await pruneAnalysisUsage(deps.db, deps.now());
  const start = Date.now();
  const budget = deps.budgetMs ?? 3 * 60_000;
  const batch = deps.batch ?? 5000;
  let total = 0;
  for (;;) {
    const n = await pruneEventsBatch(deps.db, deps.now(), batch);
    total += n;
    if (n < batch || Date.now() - start > budget) return total;
  }
}
