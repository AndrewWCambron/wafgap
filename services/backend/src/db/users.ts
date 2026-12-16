import type { Database } from './client.js';

/**
 * Our users.id for a Clerk user, creating the row on first sight. Insert-if-missing rather than
 * an upsert-update, so a normal request doesn't write (or bump updated_at).
 */
export async function ensureUser(db: Database, clerkUserId: string): Promise<string> {
  const inserted = await db
    .insertInto('users')
    .values({ clerk_user_id: clerkUserId })
    .onConflict((oc) => oc.column('clerk_user_id').doNothing())
    .returning('id')
    .executeTakeFirst();
  if (inserted) return inserted.id;
  const row = await db.selectFrom('users').select('id').where('clerk_user_id', '=', clerkUserId).executeTakeFirstOrThrow();
  return row.id;
}

export async function getUser(db: Database, id: string) {
  return db.selectFrom('users').select(['id', 'github_login']).where('id', '=', id).executeTakeFirst();
}

/**
 * Account deletion: removes the user row. Every table hangs off it with on delete cascade
 * (github_installations → projects → findings, attack_events, scans, dependency_findings), so
 * the encrypted Cloudflare tokens and all project data go with it. Returns whether a row existed.
 */
export async function deleteUser(db: Database, id: string): Promise<boolean> {
  const res = await db.deleteFrom('users').where('id', '=', id).executeTakeFirst();
  return res.numDeletedRows > 0n;
}
