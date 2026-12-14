/**
 * check_dependencies: compare the project's dependency findings (CVE/GHSA IDs named by managed
 * WAF rules) with its lockfiles at HEAD, using OSV.dev. Deterministic; no LLM. Only the
 * vulnerability IDs leave our side (to OSV), never repo contents.
 */
import { parseLockfile, summarizeDependencyCheck } from '@wafgap/analyzer';
import { OsvApiError, type OsvClient } from '@wafgap/osv';
import type { Database } from '../db/client.js';
import { listDependencyFindingsToCheck, recordDependencyCheck } from '../db/dependencyFindings.js';
import { getProjectForJob } from '../db/projects.js';
import type { RepoReader } from '../github/repo.js';
import type { JobQueue } from './queue.js';

/** Findings checked per run; more → another job. */
export const MAX_DEPENDENCY_CHECKS_PER_RUN = 50;

export async function checkDependencies(
  projectId: string,
  deps: { db: Database; repo: RepoReader; osv: OsvClient; queue: JobQueue; now: () => Date },
): Promise<number> {
  const { db } = deps;
  const project = await getProjectForJob(db, projectId);
  if (!project) return 0;
  const sha = await deps.repo.head(project);
  if (!sha) return 0;
  const now = deps.now();
  const todo = await listDependencyFindingsToCheck(db, project.id, { now, commitSha: sha });
  if (todo.length === 0) return 0;

  const lockfiles = (await deps.repo.lockfiles(project, sha)).map((f) => parseLockfile(f.path, f.content));
  const batch = todo.slice(0, MAX_DEPENDENCY_CHECKS_PER_RUN);
  for (const f of batch) {
    const lookup = await deps.osv.getVulnPackages(f.vulnId).catch((err: unknown) => ({
      error: err instanceof OsvApiError ? err.kind : 'unknown',
    }));
    await recordDependencyCheck(db, project.id, f.id, summarizeDependencyCheck(lookup, lockfiles), { now, commitSha: sha });
  }
  if (todo.length > batch.length) await deps.queue.enqueue({ type: 'check_dependencies', projectId: project.id });
  return batch.length;
}
