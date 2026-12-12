import type { FastifyInstance } from 'fastify';

export function healthRoutes(app: FastifyInstance): void {
  app.get('/health', { config: { public: true } }, async () => ({ ok: true }));
}
