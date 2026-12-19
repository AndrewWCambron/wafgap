/**
 * analyze_finding: one LLM analysis of one finding (CLAUDE.md rules 3, 4 and 6).
 * The prompt is built only by buildAnalysisPrompt; the answer is accepted only through
 * acceptAnalysis (validateVerdict). The LLM has no tools. The daily caps are reserved before the
 * call. Idempotent: a replay after the verdict was saved sees the same fingerprint and stops.
 */
import {
  acceptAnalysis,
  buildAnalysisPrompt,
  detectInjection,
  detectInjectionInCode,
  type LlmClient,
} from '@wafgap/analyzer';
import { AttackClassSchema } from '@wafgap/shared';
import type { Database } from '../db/client.js';
import {
  getFindingForAnalysis,
  noteUnanalyzable,
  recordLlmUsage,
  reserveAnalysis,
  sampleEvents,
  saveAnalysis,
} from '../db/analysis.js';
import { CAP_REACHED } from '../db/findings.js';
import { getProjectForJob } from '../db/projects.js';
import { filesFingerprint, type RepoReader } from '../github/repo.js';
import { perProjectCap, type AnalysisLimits } from './planAnalyses.js';
import { projectPlan } from '../db/billing.js';
import type { Job, JobQueue } from './queue.js';

export type AnalyzeJob = Extract<Job, { type: 'analyze_finding' }>;
export type AnalyzeOutcome = 'analyzed' | 'gone' | 'capped' | 'unchanged' | 'handler_not_found' | 'daily_cap';

export const HANDLER_NOT_FOUND = 'handler_not_found';

export async function analyzeFinding(
  job: AnalyzeJob,
  deps: {
    db: Database;
    repo: RepoReader;
    llm: LlmClient;
    now: () => Date;
    limits: AnalysisLimits;
    /** M6: notify_finding after a verdict that needs an issue, or changes one. */
    queue?: JobQueue;
    log?: (m: string, meta?: Record<string, unknown>) => void;
  },
): Promise<AnalyzeOutcome> {
  const { db } = deps;
  const log = deps.log ?? (() => {});
  const project = await getProjectForJob(db, job.projectId);
  if (!project) return 'gone';
  // Scoped by project: a job naming another project's finding finds nothing.
  const finding = await getFindingForAnalysis(db, project.id, job.findingId);
  if (!finding) return 'gone';
  if (finding.analysisNote === CAP_REACHED) return 'capped';

  const files = await deps.repo.files(project, job.commitSha, job.files);
  if (files[0]?.path !== job.files[0]) {
    await noteUnanalyzable(db, project.id, finding.id, HANDLER_NOT_FOUND);
    return 'handler_not_found';
  }
  const fingerprint = filesFingerprint(files);
  if (finding.verdict !== null && finding.analyzedFileSha === fingerprint) return 'unchanged';

  const reserved = await reserveAnalysis(db, {
    projectId: project.id,
    scanId: job.scanId,
    now: deps.now(),
    perProject: perProjectCap(deps.limits, await projectPlan(db, project.id, deps.now())),
    global: deps.limits.globalPerDay,
  });
  if (!reserved) {
    log('analyze_finding: daily cap reached', { projectId: project.id, findingId: finding.id });
    return 'daily_cap';
  }

  const events = await sampleEvents(db, project.id, finding.id);
  const prompt = buildAnalysisPrompt({
    routePattern: finding.routePattern,
    method: finding.method,
    attackClass: AttackClassSchema.parse(finding.attackClass),
    eventCount: finding.eventCount,
    sampleEvents: events,
    files,
    framework: job.framework,
  });
  const heuristic = detectInjection(events.flatMap((e) => [e.path, e.query, e.userAgent, e.ruleDescription])) || detectInjectionInCode(files);
  const analysis = await deps.llm.analyze(prompt);
  await recordLlmUsage(db, project.id, job.scanId, analysis.usage);
  const result = acceptAnalysis(analysis, prompt, heuristic);
  await saveAnalysis(db, project.id, finding.id, {
    result,
    model: analysis.model,
    promptVersion: prompt.promptVersion,
    commitSha: job.commitSha,
    fingerprint,
    at: deps.now(),
  });
  // The issue follows the verdict: open one for likely_exposed, update or close an existing one.
  // Issues and Slack both follow the verdict: exposed now, or something to close / re-arm.
  const channelOn = project.githubIssuesEnabled || project.slackConfigured;
  if (deps.queue && channelOn && (result.verdict.verdict === 'likely_exposed' || finding.githubIssueNumber !== null || finding.slackNotifiedAt !== null)) {
    await deps.queue.enqueue({ type: 'notify_finding', projectId: project.id, findingId: finding.id });
  }
  log('analyze_finding finished', { projectId: project.id, findingId: finding.id, verdict: result.verdict.verdict, note: result.note });
  return 'analyzed';
}
