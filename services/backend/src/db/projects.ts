import type { Selectable } from 'kysely';
import type { Database } from './client.js';
import type { Projects } from './generated.js';

/** A project as jobs see it. Deliberately excludes the credential ciphertext. */
export interface Project {
  id: string;
  userId: string;
  name: string;
  /** Which WAF the project reads from. Only 'cloudflare' so far (DECISIONS #29). */
  provider: 'cloudflare';
  cfZoneId: string;
  hostnames: string[];
  githubRepo: string;
  githubInstallationId: number;
  framework: string;
  pollEnabled: boolean;
  lastPolledAt: Date | null;
  lastEventAt: Date | null;
}

/**
 * Loads a project by id for background jobs, which run without a user.
 * Route handlers must use requireProject(userId, projectId) instead (CLAUDE.md rule 2).
 */
export async function getProjectForJob(db: Database, id: string): Promise<Project | null> {
  const row = await db.selectFrom('projects').select(PROJECT_COLUMNS).where('id', '=', id).executeTakeFirst();
  return row ? toProject(row) : null;
}

/** Never the credential columns: they stay in the DB until a job decrypts them. */
export const PROJECT_COLUMNS = [
  'id', 'user_id', 'name', 'provider', 'cf_zone_id', 'hostnames', 'github_repo', 'github_installation_id',
  'framework', 'poll_enabled', 'last_polled_at', 'last_event_at',
] as const;

type ProjectRow = Pick<Selectable<Projects>, (typeof PROJECT_COLUMNS)[number]>;

export function toProject(row: ProjectRow): Project {
  return {
    id: row.id,
    userId: row.user_id,
    name: row.name,
    provider: row.provider as Project['provider'],
    cfZoneId: row.cf_zone_id,
    hostnames: row.hostnames,
    githubRepo: row.github_repo,
    githubInstallationId: row.github_installation_id,
    framework: row.framework,
    pollEnabled: row.poll_enabled,
    lastPolledAt: row.last_polled_at,
    lastEventAt: row.last_event_at,
  };
}

/** Moves the ingest cursor forward only: concurrent or replayed polls can't move it back. */
export async function advanceCursor(db: Database, projectId: string, cursor: Date): Promise<void> {
  await db
    .updateTable('projects')
    .set((eb) => ({ last_event_at: eb.fn('greatest', [eb.ref('last_event_at'), eb.val(cursor)]) }))
    .where('id', '=', projectId)
    .execute();
}

export async function markPolled(db: Database, projectId: string, at: Date): Promise<void> {
  await db.updateTable('projects').set({ last_polled_at: at }).where('id', '=', projectId).execute();
}

/**
 * The encrypted credential, for jobs that are about to decrypt it (crypto/decryptingTokenSource).
 * Kept out of Project and PROJECT_COLUMNS so it never travels further than it must.
 */
export async function getProjectCredential(
  db: Database,
  projectId: string,
): Promise<{ ciphertext: Buffer; keyId: string } | null> {
  const row = await db
    .selectFrom('projects')
    .select(['credential_ciphertext', 'credential_key_id'])
    .where('id', '=', projectId)
    .executeTakeFirst();
  return row ? { ciphertext: row.credential_ciphertext, keyId: row.credential_key_id } : null;
}
