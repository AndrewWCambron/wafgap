/**
 * POST /github/webhook. Public: the HMAC is the authentication. The body arrives as raw bytes
 * (this plugin's own content-type parser) and is verified before it is parsed.
 */
import type { FastifyInstance } from 'fastify';
import type { Database } from '../../db/client.js';
import { setInstallationSuspended } from '../../db/githubInstallations.js';
import { InstallationEventSchema, verifyWebhookSignature } from '../../github/webhook.js';
import { UnauthorizedError, ValidationError } from '../../errors.js';

export const WEBHOOK_BODY_LIMIT_BYTES = 1024 * 1024;

export function githubWebhookRoutes(app: FastifyInstance, deps: { db: Database; githubWebhookSecret: string }): void {
  void app.register(async (scope) => {
    scope.removeAllContentTypeParsers();
    scope.addContentTypeParser('*', { parseAs: 'buffer', bodyLimit: WEBHOOK_BODY_LIMIT_BYTES }, (_req, body, done) => done(null, body));

    scope.post('/github/webhook', { config: { public: true } }, async (req, reply) => {
      const raw = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
      if (!verifyWebhookSignature(deps.githubWebhookSecret, raw, req.headers['x-hub-signature-256'])) {
        throw new UnauthorizedError('bad webhook signature');
      }
      // Verified: from here the body is GitHub's.
      const event = req.headers['x-github-event'];
      if (event !== 'installation') return reply.code(204).send();
      if (!String(req.headers['content-type'] ?? '').startsWith('application/json')) {
        throw new ValidationError('webhook content type must be application/json');
      }
      let payload: unknown;
      try {
        payload = JSON.parse(raw.toString('utf8'));
      } catch {
        throw new ValidationError('webhook body is not JSON');
      }
      const parsed = InstallationEventSchema.safeParse(payload);
      if (!parsed.success) throw new ValidationError('unexpected installation event');
      const { action, installation } = parsed.data;
      let updated = 0;
      if (action === 'suspend' || action === 'deleted') {
        const at = installation.suspended_at ? new Date(installation.suspended_at) : new Date();
        updated = await setInstallationSuspended(deps.db, installation.id, Number.isNaN(at.getTime()) ? new Date() : at);
      } else if (action === 'unsuspend') {
        updated = await setInstallationSuspended(deps.db, installation.id, null);
      }
      req.log.info({ event, action, updated }, 'github webhook');
      return reply.code(204).send();
    });
  });
}
