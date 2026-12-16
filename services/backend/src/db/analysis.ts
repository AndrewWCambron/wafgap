/** Findings analysis: what to analyze, the daily caps, and saving verdicts. Always scoped by project. */
import { sql } from 'kysely';
import type { LlmUsage, ValidationResult } from '@wafgap/analyzer';
import type { PromptEvent } from '@wafgap/analyzer';
import type { Database } from './client.js';
import { CAP_REACHED } from './findings.js';

export interface FindingForAnalysis {
  id: string;
  routePattern: string;
  method: string;
  attackClass: string;
  eventCount: number;
  verdict: string | null;
  analysisNote: string | null;
  analyzedFileSha: string | null;
  githubIssueNumber: number | null;
  slackNotifiedAt: Date | null;
}

const COLUMNS = ['id', 'route_pattern', 'method', 'attack_class', 'event_count', 'verdict', 'analysis_note', 'analyzed_file_sha', 'github_issue_number', 'slack_notified_at'] as const;

function toFinding(r: {
  id: string; route_pattern: string; method: string; attack_class: string; event_count: number;
  verdict: string | null; analysis_note: string | null; analyzed_file_sha: string | null; github_issue_number: number | null; slack_notified_at: Date | null;
}): FindingForAnalysis {
  return {
    id: r.id,
    routePattern: r.route_pattern,
    method: r.method,
    attackClass: r.attack_class,
    eventCount: r.event_count,
    verdict: r.verdict,
    analysisNote: r.analysis_note,
    analyzedFileSha: r.analyzed_file_sha,
    githubIssueNumber: r.github_issue_number,
    slackNotifiedAt: r.slack_notified_at,
  };
}

/** Findings of one project by id, most events first. Capped findings are never analyzed. */
export async function findingsForPlanning(db: Database, projectId: string, ids: readonly string[]): Promise<FindingForAnalysis[]> {
  if (ids.length === 0) return [];
  const rows = await db
    .selectFrom('findings')
    .select(COLUMNS)
    .where('project_id', '=', projectId)
    .where('id', 'in', [...ids])
    .where((eb) => eb.or([eb('analysis_note', 'is', null), eb('analysis_note', '!=', CAP_REACHED)]))
    .orderBy('event_count', 'desc')
    .orderBy('id')
    .execute();
  return rows.map(toFinding);
}

/** Leftovers to analyze after a poll: never analyzed and never noted (capped, handler or route gone). */
export const MAX_LEFTOVERS_PER_POLL = 20;
export async function unanalyzedFindingIds(db: Database, projectId: string, limit = MAX_LEFTOVERS_PER_POLL): Promise<string[]> {
  const rows = await db
    .selectFrom('findings')
    .select('id')
    .where('project_id', '=', projectId)
    .where('verdict', 'is', null)
    .where('analysis_note', 'is', null)
    .orderBy('first_seen', 'asc')
    .orderBy('id')
    .limit(limit)
    .execute();
  return rows.map((r) => r.id);
}

export async function getFindingForAnalysis(db: Database, projectId: string, findingId: string): Promise<FindingForAnalysis | null> {
  const r = await db.selectFrom('findings').select(COLUMNS).where('id', '=', findingId).where('project_id', '=', projectId).executeTakeFirst();
  return r ? toFinding(r) : null;
}

/** Start of the UTC day containing `now`. */
export const utcDayStart = (now: Date) => new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));

/** Analyses counted today, for one project and across all projects. */
export async function analysesToday(db: Database, projectId: string, now: Date): Promise<{ project: number; global: number }> {
  const day = utcDayStart(now);
  // `analyses_run > 0` lets the global sum use the partial index scans_analyses_day_idx.
  const r = await sql<{ project: string; global: string }>`
    select
      (select coalesce(sum(analyses_run), 0) from scans where project_id = ${projectId} and created_at >= ${day}) as project,
      (select coalesce(sum(analyses_run), 0) from scans where created_at >= ${day} and analyses_run > 0) as global
  `.execute(db);
  const row = r.rows[0]!;
  return { project: Number(row.project), global: Number(row.global) };
}

/**
 * Counts one analysis on the scan BEFORE the LLM is called, only while both daily caps have room.
 * Failed calls stay counted, so retries can't spend past the cap. Concurrent jobs (at most the
 * worker's reserved concurrency) can overshoot by that many minus one (DECISIONS #39).
 */
export async function reserveAnalysis(
  db: Database,
  opts: { projectId: string; scanId: string; now: Date; perProject: number; global: number },
): Promise<boolean> {
  const day = utcDayStart(opts.now);
  const r = await sql<{ id: string }>`
    update scans set analyses_run = analyses_run + 1
    where id = ${opts.scanId} and project_id = ${opts.projectId}
      and (select coalesce(sum(analyses_run), 0) from scans where project_id = ${opts.projectId} and created_at >= ${day}) < ${opts.perProject}
      and (select coalesce(sum(analyses_run), 0) from scans where created_at >= ${day} and analyses_run > 0) < ${opts.global}
    returning id
  `.execute(db);
  return r.rows.length === 1;
}

export async function recordLlmUsage(db: Database, projectId: string, scanId: string, usage: LlmUsage): Promise<void> {
  await db
    .updateTable('scans')
    .set((eb) => ({
      llm_input_tokens: sql<number>`${eb.ref('llm_input_tokens')} + ${usage.inputTokens + usage.cacheReadInputTokens + usage.cacheCreationInputTokens}`,
      llm_output_tokens: sql<number>`${eb.ref('llm_output_tokens')} + ${usage.outputTokens}`,
    }))
    .where('id', '=', scanId)
    .where('project_id', '=', projectId)
    .execute();
}

export const MAX_SAMPLE_EVENTS_LOADED = 8;

/** The finding's most recent events, as prompt input (still untrusted; the prompt builder sanitizes). */
export async function sampleEvents(db: Database, projectId: string, findingId: string): Promise<PromptEvent[]> {
  const rows = await db
    .selectFrom('attack_events')
    .select(['method', 'path', 'query', 'user_agent', 'rule_description', 'source'])
    .where('project_id', '=', projectId)
    .where('finding_id', '=', findingId)
    .orderBy('occurred_at', 'desc')
    .orderBy('id', 'desc')
    .limit(MAX_SAMPLE_EVENTS_LOADED)
    .execute();
  return rows.map((r) => ({ method: r.method, path: r.path, query: r.query, userAgent: r.user_agent, ruleDescription: r.rule_description, source: r.source }));
}

export interface SavedAnalysis {
  result: ValidationResult;
  model: string;
  promptVersion: string;
  commitSha: string;
  fingerprint: string;
  at: Date;
}

/** Stores a validated verdict. Only the output of acceptAnalysis reaches this function. */
export async function saveAnalysis(db: Database, projectId: string, findingId: string, a: SavedAnalysis): Promise<boolean> {
  const v = a.result.verdict;
  const r = await db
    .updateTable('findings')
    .set({
      verdict: v.verdict,
      confidence: v.confidence,
      reasoning: v.reasoning,
      suggested_fix: v.suggestedFix || null,
      code_refs: JSON.stringify(v.evidence),
      injection_suspected: v.injectionSuspected,
      analysis_note: a.result.note,
      analyzed_commit_sha: a.commitSha,
      analyzed_file_sha: a.fingerprint,
      analyzed_at: a.at,
      model: a.model,
      prompt_version: a.promptVersion,
    })
    .where('id', '=', findingId)
    .where('project_id', '=', projectId)
    .executeTakeFirst();
  return Number(r.numUpdatedRows) === 1;
}

/** Marks a finding that can't be analyzed (route gone, handler missing) without calling the LLM. */
export async function noteUnanalyzable(db: Database, projectId: string, findingId: string, note: string): Promise<void> {
  await db
    .updateTable('findings')
    .set({ analysis_note: note })
    .where('id', '=', findingId)
    .where('project_id', '=', projectId)
    .where('verdict', 'is', null)
    .execute();
}
