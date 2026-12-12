/**
 * Clerk session-token verification (networkless: Clerk's PEM public key, no call per request).
 * Checks signature (RS/ES only), exp/nbf/iat, `iss` and `azp` (authorized parties: stops a token
 * minted for another site from working here). Any failure is the same UnauthorizedError.
 */
import { verifyToken } from '@clerk/backend';
import { UnauthorizedError } from '../errors.js';

export interface SessionVerifier {
  verify(token: string): Promise<{ clerkUserId: string }>;
}

export interface ClerkVerifierOptions {
  jwtKey: string;
  issuer: string;
  authorizedParties: string[];
}

/** Real Clerk session tokens are ~1 KB; refuse anything absurd before parsing. */
export const MAX_TOKEN_CHARS = 8192;
const CLERK_USER_ID = /^user_[A-Za-z0-9]{1,64}$/;

export function createClerkVerifier(opts: ClerkVerifierOptions): SessionVerifier {
  if (opts.authorizedParties.length === 0) throw new Error('authorizedParties must not be empty');
  return {
    async verify(token) {
      if (token.length > MAX_TOKEN_CHARS) throw new UnauthorizedError('token too long');
      let payload: Record<string, unknown>;
      try {
        payload = (await verifyToken(token, {
          jwtKey: opts.jwtKey,
          issuer: opts.issuer,
          authorizedParties: opts.authorizedParties,
        })) as unknown as Record<string, unknown>;
      } catch {
        throw new UnauthorizedError('token not verified');
      }
      // A session token (has a session id) for a user, not some other Clerk-signed JWT.
      if (typeof payload.sub !== 'string' || !CLERK_USER_ID.test(payload.sub) || typeof payload.sid !== 'string') {
        throw new UnauthorizedError('not a user session token');
      }
      return { clerkUserId: payload.sub };
    },
  };
}

/** `Authorization: Bearer <token>` only. Cookies are never read (no CSRF surface). */
export function bearerToken(header: string | undefined): string {
  const m = /^Bearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/.exec(header ?? '');
  if (!m) throw new UnauthorizedError('missing or malformed bearer token');
  return m[1]!;
}
