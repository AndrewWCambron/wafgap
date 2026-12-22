/**
 * POST /projects and POST /projects/:id/scans (M3, PR B). Every check runs before anything is
 * written; the Cloudflare token goes only to Cloudflare and the cipher (CLAUDE.md rule 1).
 */
import { randomUUID } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { CloudflareCheckBodySchema, CloudflareCheckResponseSchema, CreateProjectBodySchema, ScanSchema } from '@wafgap/shared';
import { CloudflareApiError, type CloudflareClient } from '@wafgap/cloudflare';
import { requireProject } from '../../auth/requireProject.js';
import type { TokenCipher } from '../../crypto/cipher.js';
import type { Database } from '../../db/client.js';
import { getInstallationForUser } from '../../db/githubInstallations.js';
import { assertUnderProjectLimit, countProjectsForUser, insertProject } from '../../db/projects.js';
import { pausedProjectIds, userPlan } from '../../db/billing.js';
import { requestManualScan } from '../../db/scans.js';
import { ConflictError, NotFoundError, RateLimitedError, UpstreamError, ValidationError } from '../../errors.js';
import { GitHubApiError, type GitHubClient } from '../../github/client.js';
import type { JobQueue } from '../../jobs/queue.js';
import { projectDto, scanDto } from '../dto.js';
import { parse } from '../validate.js';

export interface ProjectWriteDeps {
  cipher: TokenCipher;
  createCfClient: (token: string) => CloudflareClient;
  queue: JobQueue;
}

/** Cloudflare's verdict on the token, as a fixed message. Upstream text never reaches the client. */
async function checkCloudflareToken(cf: CloudflareClient, zoneId: string): Promise<void> {
  try {
    await cf.fetchZoneSettings(zoneId);
  } catch (err) {
    if (!(err instanceof CloudflareApiError)) throw err;
    if (err.kind === 'http' && err.status !== undefined && [400, 401, 403].includes(err.status)) {
      throw new ValidationError('cloudflare.apiToken: Cloudflare rejected the token');
    }
    if (err.kind === 'graphql' || (err.kind === 'zone' && err.reason === 'zone_not_found')) {
      throw new ValidationError("cloudflare: the token cannot read this zone's analytics (needs Zone → Analytics → Read for this zone)");
    }
    if (err.kind === 'zone' && err.reason === 'analytics_disabled') {
      throw new ValidationError("cloudflare.zoneId: this zone's plan does not include firewall event analytics");
    }
    throw new UpstreamError(`cloudflare: ${err.kind}`);
  }
}

/** "Test connection" lets a user try tokens against Cloudflare: 10 per minute per user. */
export const CLOUDFLARE_CHECKS_PER_MINUTE = 10;

/**
 * Fixed one-minute windows per user, in memory. Per API instance: in Lambda each warm instance
 * counts separately, and reserved concurrency (5) bounds the total (DECISIONS #38).
 */
export function perUserLimiter(limit: number, windowMs: number, now: () => number = Date.now) {
  const windows = new Map<string, { start: number; count: number }>();
  return (userId: string): number | null => {
    const t = now();
    if (windows.size > 10_000) for (const [k, w] of windows) if (t - w.start >= windowMs) windows.delete(k);
    const w = windows.get(userId);
    if (!w || t - w.start >= windowMs) {
      windows.set(userId, { start: t, count: 1 });
      return null;
    }
    if (w.count >= limit) return (w.start + windowMs - t) / 1000;
    w.count++;
    return null;
  };
}

export function projectWriteRoutes(
  app: FastifyInstance,
  deps: { db: Database; github: GitHubClient; writes: ProjectWriteDeps; now?: () => number },
): void {
  const { db, github, writes } = deps;
  const clock = deps.now ?? Date.now;
  const checkLimit = perUserLimiter(CLOUDFLARE_CHECKS_PER_MINUTE, 60_000, deps.now);

  /** Ids only, never a token. If enqueueing fails, the queued row goes stale and stops blocking. */
  async function queueScan(projectId: string) {
    const scan = await requestManualScan(db, projectId);
    await writes.queue.enqueue({ type: 'poll_project', projectId, scanId: scan.id });
    return scan;
  }

  /** Same checks and messages as POST /projects; stores nothing. */
  app.post('/cloudflare/check', async (req) => {
    const body = parse(CloudflareCheckBodySchema, req.body);
    const wait = checkLimit(req.auth!.userId);
    if (wait !== null) throw new RateLimitedError(`At most ${CLOUDFLARE_CHECKS_PER_MINUTE} connection tests per minute.`, wait);
    await checkCloudflareToken(writes.createCfClient(body.apiToken), body.zoneId);
    return CloudflareCheckResponseSchema.parse({ ok: true });
  });

  app.post('/projects', async (req, reply) => {
    const userId = req.auth!.userId;
    const body = parse(CreateProjectBodySchema, req.body);

    // Cheapest first. insertProject re-checks the limit with the user row locked.
    assertUnderProjectLimit(await countProjectsForUser(db, userId), await userPlan(db, userId, new Date(clock())));
    const installation = await getInstallationForUser(db, userId, body.githubInstallationId);
    if (!installation) throw new NotFoundError('installation not found');
    if (installation.suspendedAt) throw new ValidationError('githubInstallationId: the GitHub App installation is suspended');

    let repo;
    try {
      repo = await github.getRepository(installation.installationId, body.githubRepo);
    } catch (err) {
      if (err instanceof GitHubApiError) throw new UpstreamError(`github: ${err.message}`);
      throw err;
    }
    if (!repo) throw new ValidationError('githubRepo: the GitHub App installation cannot access this repository');

    await checkCloudflareToken(writes.createCfClient(body.cloudflare.apiToken), body.cloudflare.zoneId);

    // The id comes first so the ciphertext is bound to it (encryption context / AAD).
    const id = randomUUID();
    const credential = await writes.cipher.encrypt(body.cloudflare.apiToken, { projectId: id, purpose: 'waf-credential' });
    const project = await insertProject(db, {
      id,
      userId,
      name: body.name,
      provider: body.provider,
      cfZoneId: body.cloudflare.zoneId,
      hostnames: body.hostnames,
      githubInstallationId: installation.installationId,
      githubRepo: repo.fullName,
      githubDefaultBranch: repo.defaultBranch,
      credential,
    }, new Date(clock()));
    req.log.info({ projectId: project.id }, 'project created');
    // The first scan starts now instead of at the next tick. Best effort: the project is already
    // saved, and the tick polls it anyway, so a failure here must not turn into an error (and a retry → 409).
    try {
      await queueScan(project.id);
    } catch (err) {
      req.log.warn({ projectId: project.id, errName: err instanceof Error ? err.name : 'unknown' }, 'first scan not queued');
    }
    return reply.code(201).send(projectDto(project));
  });

  app.post('/projects/:id/scans', async (req, reply) => {
    const project = await requireProject(db, req.auth!.userId, parse(z.object({ id: z.string().max(100) }), req.params).id);
    // DECISIONS #58: projects beyond the plan's allowance are paused.
    if ((await pausedProjectIds(db, req.auth!.userId, new Date(clock()))).includes(project.id)) {
      throw new ConflictError('This project is paused: your plan covers fewer projects. Upgrade to Pro or delete another project.');
    }
    const scan = await queueScan(project.id);
    return reply.code(202).send(ScanSchema.parse(scanDto(scan)));
  });
}
