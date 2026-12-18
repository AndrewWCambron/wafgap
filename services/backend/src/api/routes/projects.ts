/**
 * Project routes (M3, PR A: everything except POST /projects and POST /scans).
 * Every /projects/:id/** handler starts with requireProject (CLAUDE.md rule 2).
 */
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import {
  DependencyFindingPageSchema,
  FindingPageSchema,
  ListDependencyFindingsQuerySchema,
  ListEventsQuerySchema,
  ListFindingsQuerySchema,
  ListQuerySchema,
  AttackEventPageSchema,
  ProjectCoverageSchema,
  ProjectListSchema,
  ProjectUsageSchema,
  ScanPageSchema,
  UpdateFindingBodySchema,
  UpdateProjectBodySchema,
} from '@wafgap/shared';
import { requireProject } from '../../auth/requireProject.js';
import type { Database } from '../../db/client.js';
import {
  getFinding,
  listDependencyFindings,
  listEvents,
  listFindings,
  listScans,
  setDependencyFindingStatus,
  setFindingStatus,
} from '../../db/lists.js';
import { deleteProject, listProjectsForUser, updateProject } from '../../db/projects.js';
import { projectUsage, type UsageLimits } from '../../db/usage.js';
import { projectCoverage } from '../../db/coverage.js';
import { FRAMEWORKS, type FrameworkId } from '@wafgap/analyzer';
import { NotFoundError, ValidationError } from '../../errors.js';
import { dependencyFindingDto, eventDto, findingDto, projectDto, scanDto } from '../dto.js';
import { decodeCursor } from '../pagination.js';
import { parse } from '../validate.js';
import type { JobQueue } from '../../jobs/queue.js';
import type { TokenCipher } from '../../crypto/cipher.js';

const ProjectParams = z.object({ id: z.string().max(100) });
const ChildParams = z.object({ id: z.string().max(100), fid: z.string().max(100) });
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** A malformed child id is the same 404 as a missing one. */
function childId(fid: string): string {
  if (!UUID.test(fid)) throw new NotFoundError('not found');
  return fid;
}

export function projectRoutes(
  app: FastifyInstance,
  deps: { db: Database; writes?: { queue: JobQueue; cipher: TokenCipher } | undefined; limits: UsageLimits; now: () => Date },
): void {
  const { db } = deps;
  const userId = (req: { auth: { userId: string } | null }) => req.auth!.userId;
  const load = (req: { auth: { userId: string } | null; params: unknown }) =>
    requireProject(db, userId(req), parse(ProjectParams, req.params).id);

  app.get('/projects', async (req) => {
    const projects = await listProjectsForUser(db, userId(req));
    return ProjectListSchema.parse({ items: projects.map(projectDto) });
  });

  app.get('/projects/:id', async (req) => projectDto(await load(req)));

  /** M7: usage against this project's limits. Counts only; never the service-wide numbers. */
  app.get('/projects/:id/usage', async (req) => {
    const project = await load(req);
    return ProjectUsageSchema.parse(await projectUsage(db, project.id, deps.now(), deps.limits));
  });

  /** M8: can WAFGap analyze this repo (route discovery summary), and blocked requests that matched no route. */
  app.get('/projects/:id/coverage', async (req) => {
    const project = await load(req);
    const c = await projectCoverage(db, project.id, deps.now());
    const discovery = c.discovery && {
      ...c.discovery,
      // Ids we no longer know (an older summary) are left out rather than shown raw.
      detected: c.discovery.detected.filter((id): id is FrameworkId => Object.hasOwn(FRAMEWORKS, id)).map((id) => ({ id, ...FRAMEWORKS[id] })),
    };
    return ProjectCoverageSchema.parse({ ...c, discovery });
  });

  app.patch('/projects/:id', async (req) => {
    const project = await load(req);
    const { slackWebhookUrl, ...rest } = parse(UpdateProjectBodySchema, req.body);
    // The URL is a credential (THREAT_MODEL T7): encrypted here, bound to this project, and never
    // stored in plain text. Without a cipher (local, no DEV_TOKEN_KEY) it can't be set at all.
    let slackWebhook: { ciphertext: Buffer; keyId: string } | null | undefined;
    if (slackWebhookUrl === null) slackWebhook = null;
    else if (slackWebhookUrl !== undefined) {
      if (!deps.writes) throw new ValidationError('slackWebhookUrl: Slack notifications are not available on this server');
      slackWebhook = await deps.writes.cipher.encrypt(slackWebhookUrl, { projectId: project.id, purpose: 'slack-webhook' });
    }
    const updated = await updateProject(db, userId(req), project.id, { ...rest, ...(slackWebhook !== undefined ? { slackWebhook } : {}) });
    if (!updated) throw new NotFoundError('project not found');
    return projectDto(updated);
  });

  app.delete('/projects/:id', async (req, reply) => {
    const project = await load(req);
    if (!(await deleteProject(db, userId(req), project.id))) throw new NotFoundError('project not found');
    return reply.code(204).send();
  });

  app.get('/projects/:id/scans', async (req) => {
    const project = await load(req);
    const q = parse(ListQuerySchema, req.query);
    const page = await listScans(db, project.id, { cursor: decodeCursor(q.cursor, 'uuid'), limit: q.limit });
    return ScanPageSchema.parse({ items: page.items.map(scanDto), nextCursor: page.nextCursor });
  });

  app.get('/projects/:id/events', async (req) => {
    const project = await load(req);
    const q = parse(ListEventsQuerySchema, req.query);
    const page = await listEvents(db, project.id, { ...q, cursor: decodeCursor(q.cursor, 'bigint') });
    return AttackEventPageSchema.parse({ items: page.items.map(eventDto), nextCursor: page.nextCursor });
  });

  app.get('/projects/:id/findings', async (req) => {
    const project = await load(req);
    const q = parse(ListFindingsQuerySchema, req.query);
    const page = await listFindings(db, project.id, { ...q, cursor: decodeCursor(q.cursor, 'uuid') });
    return FindingPageSchema.parse({ items: page.items.map(findingDto), nextCursor: page.nextCursor });
  });

  app.get('/projects/:id/findings/:fid', async (req) => {
    const project = await load(req);
    const { fid } = parse(ChildParams, req.params);
    const row = await getFinding(db, project.id, childId(fid));
    if (!row) throw new NotFoundError('finding not found');
    return findingDto(row);
  });

  app.patch('/projects/:id/findings/:fid', async (req) => {
    const project = await load(req);
    const { fid } = parse(ChildParams, req.params);
    const { status } = parse(UpdateFindingBodySchema, req.body);
    const row = await setFindingStatus(db, project.id, childId(fid), status);
    if (!row) throw new NotFoundError('finding not found');
    // The issue follows the triage (close, or reopen) and Slack re-arms. Only the worker calls out.
    const channelOn = project.githubIssuesEnabled || project.slackConfigured;
      const hasState = row.github_issue_number !== null || row.slack_notified_at !== null;
      if (deps.writes && channelOn && (hasState || (status === 'open' && row.verdict === 'likely_exposed'))) {
      await deps.writes.queue.enqueue({ type: 'notify_finding', projectId: project.id, findingId: row.id });
    }
    return findingDto(row);
  });

  app.get('/projects/:id/dependency-findings', async (req) => {
    const project = await load(req);
    const q = parse(ListDependencyFindingsQuerySchema, req.query);
    const page = await listDependencyFindings(db, project.id, { ...q, cursor: decodeCursor(q.cursor, 'uuid') });
    return DependencyFindingPageSchema.parse({ items: page.items.map(dependencyFindingDto), nextCursor: page.nextCursor });
  });

  app.patch('/projects/:id/dependency-findings/:fid', async (req) => {
    const project = await load(req);
    const { fid } = parse(ChildParams, req.params);
    const { status } = parse(UpdateFindingBodySchema, req.body);
    const row = await setDependencyFindingStatus(db, project.id, childId(fid), status);
    if (!row) throw new NotFoundError('finding not found');
    return dependencyFindingDto(row);
  });
}
