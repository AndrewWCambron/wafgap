/**
 * Linking GitHub App installations to the signed-in user (DECISIONS #33/#34), and the onboarding
 * repo picker. Installation routes load the installation scoped to the user (404 otherwise).
 */
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import {
  GitHubAuthorizeUrlResponseSchema,
  GitHubInstallationListSchema,
  InstallationRepositoryListSchema,
  LinkInstallationsBodySchema,
  LinkInstallationsResponseSchema,
  type LinkSkipReason,
} from '@wafgap/shared';
import type { Database } from '../../db/client.js';
import {
  getInstallationForUser,
  InstallationOwnedError,
  linkInstallation,
  listInstallationsForUser,
  type LinkedInstallation,
} from '../../db/githubInstallations.js';
import { NotFoundError, UpstreamError, ValidationError } from '../../errors.js';
import { GitHubApiError, type GitHubClient } from '../../github/client.js';
import { InvalidStateError, OAuthCodeError, type GitHubOAuth } from '../../github/oauth.js';
import { parse } from '../validate.js';

export interface GitHubDeps {
  client: GitHubClient;
  oauth: GitHubOAuth;
}

const InstallationParams = z.object({ id: z.string().regex(/^[1-9]\d{0,15}$/) });

const dto = (i: LinkedInstallation) => ({
  installationId: i.installationId,
  accountLogin: i.accountLogin,
  accountType: i.accountType,
  suspended: i.suspendedAt !== null,
});

/** Upstream failures never reach the client as text: a fixed 502. */
function upstream(err: unknown): never {
  if (err instanceof GitHubApiError) throw new UpstreamError(`github: ${err.message}`);
  throw err;
}

export function githubRoutes(app: FastifyInstance, deps: { db: Database; github: GitHubDeps }): void {
  const { db, github } = deps;

  app.post('/github/authorize-url', async (req) =>
    GitHubAuthorizeUrlResponseSchema.parse({ url: github.oauth.authorizeUrl(req.auth!.userId) }),
  );

  app.post('/github/installations', async (req) => {
    const userId = req.auth!.userId;
    const { code, state } = parse(LinkInstallationsBodySchema, req.body);
    let result;
    try {
      result = await github.oauth.userInstallations(userId, code, state);
    } catch (err) {
      if (err instanceof InvalidStateError) throw new ValidationError('state: invalid or expired');
      if (err instanceof OAuthCodeError) throw new ValidationError('code: invalid or expired');
      upstream(err);
    }
    const linked: LinkedInstallation[] = [];
    const skipped: Array<{ installationId: number; accountLogin: string; reason: LinkSkipReason }> = [];
    for (const i of result.installations) {
      const base = { installationId: i.id, accountLogin: i.accountLogin };
      // Organizations: only an active admin (DECISIONS #51). Personal accounts: only the account
      // itself, by numeric id (logins can be renamed and reused).
      if (i.accountType === 'Organization' && !i.orgAdmin) skipped.push({ ...base, reason: 'not_org_admin' });
      else if (i.accountType === 'User' && i.accountId !== result.githubUser.id) skipped.push({ ...base, reason: 'other_account' });
      else {
        const li = { installationId: i.id, accountLogin: i.accountLogin, accountType: i.accountType, suspendedAt: i.suspendedAt };
        try {
          await linkInstallation(db, userId, li);
          linked.push(li);
        } catch (err) {
          if (!(err instanceof InstallationOwnedError)) throw err;
          skipped.push({ ...base, reason: 'linked_to_another_user' });
        }
      }
    }
    req.log.info({ linked: linked.length, skipped: skipped.length }, 'github installations linked');
    return LinkInstallationsResponseSchema.parse({ linked: linked.map(dto), skipped, truncated: result.truncated });
  });

  app.get('/github/installations', async (req) =>
    GitHubInstallationListSchema.parse({ items: (await listInstallationsForUser(db, req.auth!.userId)).map(dto) }),
  );

  app.get('/github/installations/:id/repositories', async (req) => {
    const id = Number(parse(InstallationParams, req.params).id);
    const inst = await getInstallationForUser(db, req.auth!.userId, id);
    if (!inst) throw new NotFoundError('installation not found');
    if (inst.suspendedAt) throw new ValidationError('installation is suspended');
    const r = await github.client.listRepositories(id).catch(upstream);
    return InstallationRepositoryListSchema.parse({ items: r.repos, truncated: r.truncated });
  });
}
