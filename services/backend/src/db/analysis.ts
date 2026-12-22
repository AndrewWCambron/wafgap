/** Findings analysis: what to analyze and saving verdicts (the daily limits: analysisUsage.ts). Always scoped by project. */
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
