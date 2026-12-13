/**
 * POST /projects and POST /projects/:id/scans (M3, PR B). Every check runs before anything is
 * written; the Cloudflare token goes only to Cloudflare and the cipher (CLAUDE.md rule 1).
 */
import { randomUUID } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { CreateProjectBodySchema, ScanSchema } from '@wafgap/shared';
import { CloudflareApiError, type CloudflareClient } from '@wafgap/cloudflare';
import { requireProject } from '../../auth/requireProject.js';
import type { TokenCipher } from '../../crypto/cipher.js';
import type { Database } from '../../db/client.js';
import { getInstallationForUser } from '../../db/githubInstallations.js';
import { countProjectsForUser, insertProject, MAX_PROJECTS_PER_USER } from '../../db/projects.js';
import { requestManualScan } from '../../db/scans.js';
import { ConflictError, NotFoundError, UpstreamError, ValidationError } from '../../errors.js';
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

export function projectWriteRoutes(app: FastifyInstance, deps: { db: Database; github: GitHubClient; writes: ProjectWriteDeps }): void {
  const { db, github, writes } = deps;

  app.post('/projects', async (req, reply) => {
    const userId = req.auth!.userId;
    const body = parse(CreateProjectBodySchema, req.body);

    // Cheapest first. insertProject re-checks the limit with the user row locked.
    if ((await countProjectsForUser(db, userId)) >= MAX_PROJECTS_PER_USER) {
      throw new ConflictError(`Project limit reached (${MAX_PROJECTS_PER_USER}).`);
    }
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
    const credential = await writes.cipher.encrypt(body.cloudflare.apiToken, { projectId: id });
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
    });
    req.log.info({ projectId: project.id }, 'project created');
    return reply.code(201).send(projectDto(project));
  });

  app.post('/projects/:id/scans', async (req, reply) => {
    const project = await requireProject(db, req.auth!.userId, parse(z.object({ id: z.string().max(100) }), req.params).id);
    const scan = await requestManualScan(db, project.id);
    // Ids only, never a token. If enqueueing fails, the queued row goes stale and stops blocking.
    await writes.queue.enqueue({ type: 'poll_project', projectId: project.id, scanId: scan.id });
    return reply.code(202).send(ScanSchema.parse(scanDto(scan)));
  });
}
