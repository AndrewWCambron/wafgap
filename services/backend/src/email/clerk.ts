/**
 * The address for a user's digest: their primary, verified email in Clerk, read at send time and
 * never stored (PRIVACY.md). Null when the Clerk user is gone or has no verified primary email.
 * The address is returned to the caller only; it must never be logged.
 */
import { createClerkClient } from '@clerk/backend';
import { isClerkAPIResponseError } from '@clerk/backend/errors';

export type EmailLookup = (clerkUserId: string) => Promise<string | null>;

export function createClerkEmailLookup(secretKey: string): EmailLookup {
  const clerk = createClerkClient({ secretKey });
  return async (clerkUserId) => {
    let user;
    try {
      user = await clerk.users.getUser(clerkUserId);
    } catch (err) {
      if (isClerkAPIResponseError(err) && err.status === 404) return null;
      throw err;
    }
    const primary = user.emailAddresses.find((a) => a.id === user.primaryEmailAddressId);
    return primary && primary.verification?.status === 'verified' ? primary.emailAddress : null;
  };
}
