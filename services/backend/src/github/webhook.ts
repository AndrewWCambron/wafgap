/**
 * GitHub webhook signature check (CLAUDE.md rule 8, THREAT_MODEL T5): HMAC-SHA256 over the raw
 * body bytes, constant-time comparison, before anything parses the body.
 */
import { createHmac, timingSafeEqual } from 'node:crypto';
import { z } from 'zod';

const SIGNATURE_RE = /^sha256=([0-9a-f]{64})$/;

export function verifyWebhookSignature(secret: string, rawBody: Buffer, header: string | string[] | undefined): boolean {
  if (typeof header !== 'string') return false;
  const m = SIGNATURE_RE.exec(header);
  if (!m) return false;
  const expected = createHmac('sha256', secret).update(rawBody).digest();
  const given = Buffer.from(m[1]!, 'hex');
  return given.length === expected.length && timingSafeEqual(given, expected);
}

/** The only event we act on. Everything else is acknowledged and ignored. */
export const InstallationEventSchema = z.object({
  action: z.string().max(64),
  installation: z.object({ id: z.number().int().positive(), suspended_at: z.string().nullable().optional() }),
});
