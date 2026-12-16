/**
 * DB rows → API responses. Every response goes through its packages/shared schema, so a column
 * can't leak by accident: no credentials, no Slack URL (only whether it is set), no raw event.
 */
import {
  AttackEventSchema,
  DependencyFindingSchema,
  FindingSchema,
  ProjectSchema,
  ScanSchema,
  type ProjectDto,
} from '@wafgap/shared';
import type { Project } from '../db/projects.js';

const iso = (d: Date | null) => (d ? d.toISOString() : null);

export function projectDto(p: Project): ProjectDto {
  return ProjectSchema.parse({
    id: p.id,
    name: p.name,
    provider: p.provider,
    cloudflare: { zoneId: p.cfZoneId },
    githubRepo: p.githubRepo,
    githubDefaultBranch: p.githubDefaultBranch,
    hostnames: p.hostnames,
    framework: p.framework,
    pollEnabled: p.pollEnabled,
    githubIssuesEnabled: p.githubIssuesEnabled,
    slackWebhookConfigured: p.slackWebhookUrl !== null,
    lastPolledAt: iso(p.lastPolledAt),
    lastEventAt: iso(p.lastEventAt),
    createdAt: p.createdAt.toISOString(),
  });
}

export function scanDto(r: {
  id: string; trigger: string; status: string; events_fetched: number; events_inserted: number;
  findings_touched: number; analyses_run: number; error: string | null; started_at: Date | null;
  finished_at: Date | null; created_at: Date;
}) {
  return ScanSchema.parse({
    id: r.id,
    trigger: r.trigger,
    status: r.status,
    eventsFetched: r.events_fetched,
    eventsInserted: r.events_inserted,
    findingsTouched: r.findings_touched,
    analysesRun: r.analyses_run,
    error: r.error,
    startedAt: iso(r.started_at),
    finishedAt: iso(r.finished_at),
    createdAt: r.created_at.toISOString(),
  });
}

export function eventDto(r: {
  id: number; request_id: string; occurred_at: Date; action: string; source: string; rule_id: string | null;
  rule_description: string | null; attack_class: string; method: string | null; host: string | null; path: string;
  query: string | null; user_agent: string | null; country: string | null; matched_route: string | null;
  finding_id: string | null;
}) {
  return AttackEventSchema.parse({
    id: r.id,
    requestId: r.request_id,
    occurredAt: r.occurred_at.toISOString(),
    action: r.action,
    source: r.source,
    ruleId: r.rule_id,
    ruleDescription: r.rule_description,
    attackClass: r.attack_class,
    method: r.method,
    host: r.host,
    path: r.path,
    query: r.query,
    userAgent: r.user_agent,
    country: r.country,
    matchedRoute: r.matched_route,
    findingId: r.finding_id,
  });
}

export function findingDto(r: {
  id: string; route_pattern: string; method: string; attack_class: string; verdict: string | null;
  confidence: string | null; reasoning: string | null; suggested_fix: string | null; code_refs: unknown;
  injection_suspected: boolean; analysis_note: string | null; analyzed_commit_sha: string | null;
  analyzed_at: Date | null; model: string | null; prompt_version: string | null; event_count: number;
  first_seen: Date; last_seen: Date; status: string; github_issue_number: number | null;
}) {
  return FindingSchema.parse({
    id: r.id,
    routePattern: r.route_pattern,
    method: r.method,
    attackClass: r.attack_class,
    verdict: r.verdict,
    confidence: r.confidence,
    reasoning: r.reasoning,
    suggestedFix: r.suggested_fix,
    codeRefs: r.code_refs,
    injectionSuspected: r.injection_suspected,
    analysisNote: r.analysis_note,
    analyzedCommitSha: r.analyzed_commit_sha,
    analyzedAt: iso(r.analyzed_at),
    model: r.model,
    promptVersion: r.prompt_version,
    eventCount: r.event_count,
    firstSeen: r.first_seen.toISOString(),
    lastSeen: r.last_seen.toISOString(),
    status: r.status,
    githubIssueNumber: r.github_issue_number,
  });
}

export function dependencyFindingDto(r: {
  id: string; vuln_id: string; rule_ids: string[]; event_count: number; first_seen: Date; last_seen: Date;
  exposure: string | null; exposures: unknown; advisory_ids: string[]; osv_summary: string | null;
  check_note: string | null; checked_at: Date | null; status: string; github_issue_number: number | null;
}) {
  return DependencyFindingSchema.parse({
    id: r.id,
    vulnId: r.vuln_id,
    ruleIds: r.rule_ids,
    eventCount: r.event_count,
    firstSeen: r.first_seen.toISOString(),
    lastSeen: r.last_seen.toISOString(),
    exposure: r.exposure,
    exposures: r.exposures,
    advisoryIds: r.advisory_ids,
    osvSummary: r.osv_summary,
    checkNote: r.check_note,
    checkedAt: iso(r.checked_at),
    status: r.status,
    githubIssueNumber: r.github_issue_number,
  });
}
