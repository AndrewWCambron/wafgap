/**
 * One-click unsubscribe tokens for the email digest (M7, THREAT_MODEL T9). HMAC-SHA256 of a
 * versioned, purpose-bound message with the user's id: a token only ever turns that user's
 * email digest off, and can't be forged without EMAIL_UNSUBSCRIBE_SECRET. Compared in constant
 * time. No expiry: an unsubscribe link in an old email must keep working.
 */
import { createHmac, timingSafeEqual } from 'node:crypto';

const PURPOSE = 'wafgap:email-digest-unsubscribe:v1:';

export function unsubscribeToken(secret: string, userId: string): string {
  return createHmac('sha256', secret).update(PURPOSE + userId).digest('base64url');
}

export function verifyUnsubscribeToken(secret: string, userId: string, token: string): boolean {
  if (!/^[A-Za-z0-9_-]{43}$/.test(token)) return false;
  const expected = Buffer.from(unsubscribeToken(secret, userId));
  const given = Buffer.from(token);
  return given.length === expected.length && timingSafeEqual(given, expected);
}
