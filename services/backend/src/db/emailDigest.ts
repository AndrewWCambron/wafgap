/** M7 email digest: per-user state and the user's projects. Every query is scoped by user id. */
import { sql } from 'kysely';
import type { Database } from './client.js';

/** Users who may get the email: digest on, at least one project. */
export async function listEmailDigestUsers(db: Database): Promise<string[]> {
  const rows = await db
    .selectFrom('users as u')
    .select('u.id')
    .where('u.email_digest_enabled', '=', true)
    .where(({ exists, selectFrom }) => exists(selectFrom('projects as p').select('p.id').whereRef('p.user_id', '=', 'u.id')))
    .orderBy('u.id')
    .execute();
  return rows.map((r) => r.id);
}

export interface EmailDigestUser {
  clerkUserId: string;
  enabled: boolean;
  lastWeek: string | null;
  projects: Array<{ id: string; name: string }>;
}

export async function getEmailDigestUser(db: Database, userId: string): Promise<EmailDigestUser | undefined> {
  // As text: pg would parse a date as local midnight, which can shift the day.
  const u = await db
    .selectFrom('users')
    .select(['clerk_user_id', 'email_digest_enabled', sql<string | null>`to_char(email_digest_last_week, 'YYYY-MM-DD')`.as('last_week')])
    .where('id', '=', userId)
    .executeTakeFirst();
  if (!u) return undefined;
  const projects = await db.selectFrom('projects').select(['id', 'name']).where('user_id', '=', userId).orderBy('created_at').orderBy('id').execute();
  return { clerkUserId: u.clerk_user_id, enabled: u.email_digest_enabled, lastWeek: u.last_week, projects };
}

export async function recordEmailDigest(db: Database, userId: string, weekStart: string): Promise<void> {
  await db.updateTable('users').set({ email_digest_last_week: weekStart }).where('id', '=', userId).execute();
}

export async function getEmailDigestEnabled(db: Database, userId: string): Promise<boolean | undefined> {
  const r = await db.selectFrom('users').select('email_digest_enabled').where('id', '=', userId).executeTakeFirst();
  return r?.email_digest_enabled;
}

/** Returns whether the user exists. */
export async function setEmailDigestEnabled(db: Database, userId: string, enabled: boolean): Promise<boolean> {
  const r = await db.updateTable('users').set({ email_digest_enabled: enabled }).where('id', '=', userId).executeTakeFirst();
  return r.numUpdatedRows > 0n;
}
