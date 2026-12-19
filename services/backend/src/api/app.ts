/**
 * The Fastify API. Knows nothing about Lambda (src/api/lambda.ts arrives with M5; local.ts
 * listens on a port). Every route needs a Clerk session token unless it sets
 * `config: { public: true }`.
 */
import Fastify, { type FastifyInstance, type FastifyServerOptions } from 'fastify';
import type { Database } from '../db/client.js';
import { ensureUser } from '../db/users.js';
import { bearerToken, type SessionVerifier } from '../auth/verify.js';
import { registerErrorHandlers } from './errors.js';
import { LIMIT_DEFAULTS } from '../config.js';
import type { UsageLimits } from '../db/usage.js';
import { githubRoutes, type GitHubDeps } from './routes/github.js';
import { githubWebhookRoutes } from './routes/githubWebhook.js';
import { healthRoutes } from './routes/health.js';
import { meRoutes } from './routes/me.js';
import { billingRoutes, type BillingDeps } from './routes/billing.js';
import { emailRoutes } from './routes/email.js';
import { projectRoutes } from './routes/projects.js';
import { projectWriteRoutes, type ProjectWriteDeps } from './routes/projectWrites.js';

export interface AuthContext {
  /** Our users.id. */
  userId: string;
  clerkUserId: string;
}

declare module 'fastify' {
  interface FastifyRequest {
    auth: AuthContext | null;
  }
  interface FastifyContextConfig {
    /** Skip authentication for this route. */
    public?: boolean;
  }
}

/**
 * THREAT_MODEL T4. pino paths match whole keys: the token arrives nested as cloudflare.apiToken.
 */
export const REDACT_PATHS = [
  'req.headers.authorization',
  'req.headers.cookie',
  '*.apiToken',
  '*.*.apiToken',
  '*.token',
  '*.secret',
  '*.privateKey',
  '*.cookie',
];

export const BODY_LIMIT_BYTES = 64 * 1024;

export interface AppDeps {
  db: Database;
  verifier: SessionVerifier;
  /** Without it, POST /github/webhook is not registered (404). */
  githubWebhookSecret?: string | undefined;
  /** Without it, the /github linking and repo routes are not registered. */
  github?: GitHubDeps | undefined;
  /** Cipher, Cloudflare client and queue. With `github`, enables POST /projects and POST .../scans. */
  writes?: ProjectWriteDeps | undefined;
  /** M9: Stripe client + webhook secret. Without it, checkout, portal and POST /stripe/webhook are not registered. */
  billing?: BillingDeps | undefined;
  /** M7: verifies one-click unsubscribe links. Without it, POST /email/unsubscribe is not registered. */
  emailUnsubscribeSecret?: string | undefined;
  /** pino options (level, stream). False disables logging. */
  logger?: FastifyServerOptions['logger'];
  /** The limits GET /projects/:id/usage reports (the worker enforces the same config). Default: LIMIT_DEFAULTS. */
  limits?: UsageLimits | undefined;
  now?: (() => Date) | undefined;
}

export function loggerOptions(level: string, stream?: { write(msg: string): void }): FastifyServerOptions['logger'] {
  return {
    level,
    redact: { paths: REDACT_PATHS, censor: '[REDACTED]' },
    // Method and route only: no headers, no client IP.
    serializers: {
      req: (req: { method: string; url: string; routeOptions?: { url?: string } }) => ({
        method: req.method,
        url: req.url.split('?')[0],
      }),
    },
    ...(stream ? { stream } : {}),
  } as FastifyServerOptions['logger'];
}

export function buildApp(deps: AppDeps): FastifyInstance {
  const app = Fastify({
    logger: deps.logger ?? false,
    bodyLimit: BODY_LIMIT_BYTES,
    // Behind API Gateway the client IP is in a header we don't need; never trust X-Forwarded-*.
    trustProxy: false,
  });

  app.decorateRequest('auth', null);
  app.addHook('onRequest', async (request) => {
    if (request.routeOptions.config?.public) return;
    const token = bearerToken(request.headers.authorization);
    const { clerkUserId } = await deps.verifier.verify(token);
    request.auth = { userId: await ensureUser(deps.db, clerkUserId), clerkUserId };
  });

  registerErrorHandlers(app);
  healthRoutes(app);
  const now = deps.now ?? (() => new Date());
  const limits = deps.limits ?? LIMIT_DEFAULTS;
  meRoutes(app, { db: deps.db, billingClient: deps.billing?.client });
  billingRoutes(app, { db: deps.db, billing: deps.billing, limits, now });
  projectRoutes(app, { db: deps.db, writes: deps.writes, limits, now });
  if (deps.github) githubRoutes(app, { db: deps.db, github: deps.github });
  if (deps.github && deps.writes) projectWriteRoutes(app, { db: deps.db, github: deps.github.client, writes: deps.writes, now: () => now().getTime() });
  if (deps.emailUnsubscribeSecret) emailRoutes(app, { db: deps.db, unsubscribeSecret: deps.emailUnsubscribeSecret });
  if (deps.githubWebhookSecret) githubWebhookRoutes(app, { db: deps.db, githubWebhookSecret: deps.githubWebhookSecret });
  return app;
}
