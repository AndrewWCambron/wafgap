/**
 * Typed errors (CLAUDE.md → Conventions). The Fastify error handler (M3) maps them to HTTP;
 * messages must be safe to show: no secrets, no upstream bodies, no stack traces.
 */
export class NotFoundError extends Error {
  override readonly name = 'NotFoundError';
}
export class ValidationError extends Error {
  override readonly name = 'ValidationError';
}
export class UpstreamError extends Error {
  override readonly name = 'UpstreamError';
}
/** 401. The message is never shown: every auth failure returns the same body. */
export class UnauthorizedError extends Error {
  override readonly name = 'UnauthorizedError';
}
