import type { FastifyInstance } from 'fastify';
import { MeResponseSchema } from '@wafgap/shared';
import type { Database } from '../../db/client.js';
import { getUser } from '../../db/users.js';
import { NotFoundError } from '../../errors.js';

export function meRoutes(app: FastifyInstance, deps: { db: Database }): void {
  app.get('/me', async (request) => {
    const user = await getUser(deps.db, request.auth!.userId);
    if (!user) throw new NotFoundError('user not found');
    return MeResponseSchema.parse({ id: user.id, githubLogin: user.github_login });
  });
}
