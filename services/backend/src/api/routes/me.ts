import type { FastifyInstance } from 'fastify';
import { MeResponseSchema } from '@wafgap/shared';
import type { Database } from '../../db/client.js';
import { deleteUser, getUser } from '../../db/users.js';
import { NotFoundError } from '../../errors.js';

export function meRoutes(app: FastifyInstance, deps: { db: Database }): void {
  app.get('/me', async (request) => {
    const user = await getUser(deps.db, request.auth!.userId);
    if (!user) throw new NotFoundError('user not found');
    return MeResponseSchema.parse({ id: user.id, githubLogin: user.github_login });
  });

  /**
   * Delete the caller's account and everything under it (db/users.ts deleteUser). Only ever the
   * caller's own row: the id comes from the verified session, never from the request. 204 even
   * when nothing was left (the auth hook re-creates an empty row on a repeat call; it's deleted
   * again), so retries are safe. The web app then deletes the Clerk user and signs out.
   */
  app.delete('/me', async (request, reply) => {
    const existed = await deleteUser(deps.db, request.auth!.userId);
    request.log.info({ existed }, 'account deleted');
    return reply.code(204).send();
  });
}
