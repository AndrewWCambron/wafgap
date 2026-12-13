/**
 * The one error handler (CLAUDE.md → Conventions). Bodies are always
 * { error: { code, message } } with fixed, safe messages: no stack traces, no upstream text.
 */
import type { FastifyError, FastifyInstance } from 'fastify';
import type { ApiErrorCode } from '@wafgap/shared';
import { ConflictError, NotFoundError, RateLimitedError, UnauthorizedError, UpstreamError, ValidationError } from '../errors.js';

export function errorBody(code: ApiErrorCode, message: string) {
  return { error: { code, message } };
}

export function registerErrorHandlers(app: FastifyInstance): void {
  app.setErrorHandler((err: FastifyError, request, reply) => {
    if (err instanceof UnauthorizedError) {
      return reply.status(401).send(errorBody('unauthorized', 'Authentication required.'));
    }
    if (err instanceof NotFoundError) return reply.status(404).send(errorBody('not_found', 'Not found.'));
    if (err instanceof ValidationError) return reply.status(400).send(errorBody('validation_error', err.message));
    if (err instanceof ConflictError) return reply.status(409).send(errorBody('conflict', err.message));
    if (err instanceof RateLimitedError) {
      return reply
        .status(429)
        .header('retry-after', String(Math.max(1, Math.ceil(err.retryAfterSeconds))))
        .send(errorBody('rate_limited', err.message));
    }
    if (err instanceof UpstreamError) {
      request.log.warn({ err }, 'upstream error');
      return reply.status(502).send(errorBody('upstream_error', 'An upstream service failed. Try again later.'));
    }
    // Fastify's own client errors (bad JSON, body too large, unsupported media type).
    if (typeof err.code === 'string' && err.code.startsWith('FST_') && err.statusCode && err.statusCode >= 400 && err.statusCode < 500) {
      const code: ApiErrorCode = err.statusCode === 413 ? 'payload_too_large' : 'bad_request';
      return reply.status(err.statusCode).send(errorBody(code, code === 'payload_too_large' ? 'Request body too large.' : 'Bad request.'));
    }
    if (err instanceof SyntaxError && err.statusCode === 400) {
      return reply.status(400).send(errorBody('bad_request', 'Bad request.'));
    }
    request.log.error({ err }, 'unhandled error');
    return reply.status(500).send(errorBody('internal_error', 'Internal error.'));
  });

  app.setNotFoundHandler((_request, reply) => reply.status(404).send(errorBody('not_found', 'Not found.')));
}
