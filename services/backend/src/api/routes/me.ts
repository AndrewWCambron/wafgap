import type { FastifyInstance } from 'fastify';
import { MeResponseSchema, MeSettingsSchema, UpdateMeSettingsBodySchema } from '@wafgap/shared';
import type { Database } from '../../db/client.js';
import { getEmailDigestEnabled, setEmailDigestEnabled } from '../../db/emailDigest.js';
import { deleteUser, getUser } from '../../db/users.js';
import { getUserBilling } from '../../db/billing.js';
import type { BillingClient } from '../../billing/stripe.js';
import { NotFoundError, UpstreamError } from '../../errors.js';
import { upstream } from './billing.js';
import { parse } from '../validate.js';

export function meRoutes(app: FastifyInstance, deps: { db: Database; billingClient?: BillingClient | undefined }): void {
  app.get('/me', async (request) => {
    const user = await getUser(deps.db, request.auth!.userId);
    if (!user) throw new NotFoundError('user not found');
    return MeResponseSchema.parse({ id: user.id, githubLogin: user.github_login });
  });

  /** M7: the caller's own settings (the id comes from the session only). */
  app.get('/me/settings', async (request) => {
    const emailDigest = await getEmailDigestEnabled(deps.db, request.auth!.userId);
    if (emailDigest === undefined) throw new NotFoundError('user not found');
    return MeSettingsSchema.parse({ emailDigest });
  });

  app.patch('/me/settings', async (request) => {
    const body = parse(UpdateMeSettingsBodySchema, request.body);
    if (!(await setEmailDigestEnabled(deps.db, request.auth!.userId, body.emailDigest))) throw new NotFoundError('user not found');
    return MeSettingsSchema.parse({ emailDigest: body.emailDigest });
  });

  /**
   * Delete the caller's account and everything under it (db/users.ts deleteUser). Only ever the
   * caller's own row: the id comes from the verified session, never from the request. 204 even
   * when nothing was left (the auth hook re-creates an empty row on a repeat call; it's deleted
   * again), so retries are safe. The web app then deletes the Clerk user and signs out.
   * M9: a Stripe customer is deleted first, which cancels any subscription immediately. If that
   * fails, nothing is deleted (502): an account must never go while its subscription keeps billing.
   */
  app.delete('/me', async (request, reply) => {
    const customerId = (await getUserBilling(deps.db, request.auth!.userId))?.customerId;
    if (customerId) {
      if (!deps.billingClient) throw new UpstreamError('stripe: billing not configured, cannot cancel the subscription');
      await upstream('customer delete', () => deps.billingClient!.deleteCustomer(customerId));
      request.log.info({ userId: request.auth!.userId }, 'stripe customer deleted');
    }
    const existed = await deleteUser(deps.db, request.auth!.userId);
    request.log.info({ existed }, 'account deleted');
    return reply.code(204).send();
  });
}
