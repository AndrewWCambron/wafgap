/**
 * POST /email/unsubscribe (M7, THREAT_MODEL T9): turns one user's email digest off. Public: no
 * session. Authorized only by the link's token, an HMAC of the user id (email/token.ts), so it can
 * turn off the digest of the user it was issued for and nothing else. RFC 8058 one-click: mail
 * providers POST `List-Unsubscribe=One-Click` as a form; the body is ignored. Never on GET: mail
 * scanners open links. Idempotent; a deleted user is the same 200.
 */
import type { FastifyInstance } from 'fastify';
import { EmailUnsubscribeQuerySchema } from '@wafgap/shared';
import type { Database } from '../../db/client.js';
import { setEmailDigestEnabled } from '../../db/emailDigest.js';
import { verifyUnsubscribeToken } from '../../email/token.js';
import { ValidationError } from '../../errors.js';
import { parse } from '../validate.js';

export function emailRoutes(app: FastifyInstance, deps: { db: Database; unsubscribeSecret: string }): void {
  app.register(async (scope) => {
    // Any content type (the one-click form, JSON or none), read and ignored.
    scope.removeAllContentTypeParsers();
    scope.addContentTypeParser('*', { parseAs: 'buffer', bodyLimit: 1024 }, (_req, _body, done) => done(null, null));

    scope.post('/email/unsubscribe', { config: { public: true } }, async (req) => {
      const q = parse(EmailUnsubscribeQuerySchema, req.query);
      if (!verifyUnsubscribeToken(deps.unsubscribeSecret, q.u, q.t)) throw new ValidationError("This unsubscribe link isn't valid.");
      await setEmailDigestEnabled(deps.db, q.u, false);
      req.log.info('email digest unsubscribed');
      return { ok: true };
    });
  });
}
