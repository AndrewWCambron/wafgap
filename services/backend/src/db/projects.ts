import type { Selectable } from 'kysely';
import type { Database } from './client.js';
import { ConflictError } from '../errors.js';
import { MAX_PROJECTS, planAt, type Plan } from '../billing/entitlement.js';
import type { Projects } from './generated.js';

/** A project as jobs see it. Deliberately excludes the ciphertexts (Cloudflare token, Slack URL). */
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
  /** M6: open GitHub Issues for likely_exposed findings (private repos only). */
  githubIssuesEnabled: boolean;
  githubDefaultBranch: string;
  /**
   * Whether a Slack webhook is set. The URL itself is encrypted (DECISIONS #53) and only the
   * notify job decrypts it (getSlackWebhookCredential).
   */
  slackConfigured: boolean;
  lastPolledAt: Date | null;
  lastEventAt: Date | null;
  createdAt: Date;
}

/**
 * Loads a project by id for background jobs, which run without a user.
 * Route handlers must use requireProject(userId, projectId) instead (CLAUDE.md rule 2).
 */
export async function getProjectForJob(db: Database, id: string): Promise<Project | null> {
  const row = await db.selectFrom('projects').select(PROJECT_COLUMNS).where('id', '=', id).executeTakeFirst();
  return row ? toProject(row) : null;
}

/**
 * Never the ciphertext columns: they stay in the DB until a job decrypts them. The Slack key id
 * only says whether a webhook is set.
 */
export const PROJECT_COLUMNS = [
  'id', 'user_id', 'name', 'provider', 'cf_zone_id', 'hostnames', 'github_repo', 'github_installation_id',
  'framework', 'poll_enabled', 'github_issues_enabled', 'github_default_branch', 'slack_webhook_key_id', 'last_polled_at', 'last_event_at',
  'created_at',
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
    githubIssuesEnabled: row.github_issues_enabled,
    githubDefaultBranch: row.github_default_branch,
    slackConfigured: row.slack_webhook_key_id !== null,
    lastPolledAt: row.last_polled_at,
    lastEventAt: row.last_event_at,
    createdAt: row.created_at,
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

/**
 * The encrypted Slack webhook URL, for notify_finding (crypto/decryptingSlackWebhookSource).
 * null: no webhook (or no project). Kept out of Project, like the Cloudflare credential.
 */
export async function getSlackWebhookCredential(
  db: Database,
  projectId: string,
): Promise<{ ciphertext: Buffer; keyId: string } | null> {
  const row = await db
    .selectFrom('projects')
    .select(['slack_webhook_ciphertext', 'slack_webhook_key_id'])
    .where('id', '=', projectId)
    .executeTakeFirst();
  if (!row?.slack_webhook_ciphertext || !row.slack_webhook_key_id) return null;
  return { ciphertext: row.slack_webhook_ciphertext, keyId: row.slack_webhook_key_id };
}

export const MAX_PROJECTS_LISTED = 100;

/** The user's projects, newest first. Scoped by user_id: the list equivalent of requireProject. */
export async function listProjectsForUser(db: Database, userId: string): Promise<Project[]> {
  const rows = await db
    .selectFrom('projects')
    .select(PROJECT_COLUMNS)
    .where('user_id', '=', userId)
    .orderBy('created_at', 'desc')
    .orderBy('id', 'desc')
    .limit(MAX_PROJECTS_LISTED)
    .execute();
  return rows.map(toProject);
}

export interface ProjectPatch {
  name?: string;
  pollEnabled?: boolean;
  githubIssuesEnabled?: boolean;
  /** Already encrypted (purpose 'slack-webhook'); null clears it. Never a plaintext URL. */
  slackWebhook?: { ciphertext: Buffer; keyId: string } | null;
}

/** Call only with a project already loaded through requireProject; still scoped by user. */
export async function updateProject(db: Database, userId: string, projectId: string, patch: ProjectPatch): Promise<Project | null> {
  const row = await db
    .updateTable('projects')
    .set({
      ...(patch.name !== undefined ? { name: patch.name } : {}),
      ...(patch.pollEnabled !== undefined ? { poll_enabled: patch.pollEnabled } : {}),
      ...(patch.githubIssuesEnabled !== undefined ? { github_issues_enabled: patch.githubIssuesEnabled } : {}),
      ...(patch.slackWebhook !== undefined
        ? { slack_webhook_ciphertext: patch.slackWebhook?.ciphertext ?? null, slack_webhook_key_id: patch.slackWebhook?.keyId ?? null }
        : {}),
    })
    .where('id', '=', projectId)
    .where('user_id', '=', userId)
    .returning(PROJECT_COLUMNS)
    .executeTakeFirst();
  return row ? toProject(row) : null;
}

/** Deletes the project; its events, findings, scans and encrypted credential cascade. */
export async function deleteProject(db: Database, userId: string, projectId: string): Promise<boolean> {
  const r = await db.deleteFrom('projects').where('id', '=', projectId).where('user_id', '=', userId).executeTakeFirst();
  return Number(r.numDeletedRows) === 1;
}


/** DECISIONS #35, #58: bounds polling and LLM cost per user: 1 project on Free, 10 on Pro. */
export function assertUnderProjectLimit(count: number, plan: Plan): void {
  if (count < MAX_PROJECTS[plan]) return;
  throw new ConflictError(
    plan === 'free'
      ? `The Free plan includes ${MAX_PROJECTS.free} project. Upgrade to Pro for up to ${MAX_PROJECTS.pro}.`
      : `Project limit reached (${MAX_PROJECTS.pro}).`,
  );
}

export async function countProjectsForUser(db: Database, userId: string): Promise<number> {
  const r = await db.selectFrom('projects').select((eb) => eb.fn.countAll<string>().as('n')).where('user_id', '=', userId).executeTakeFirstOrThrow();
  return Number(r.n);
}

export interface NewProject {
  id: string;
  userId: string;
  name: string;
  provider: 'cloudflare';
  cfZoneId: string;
  hostnames: string[];
  githubInstallationId: number;
  githubRepo: string;
  githubDefaultBranch: string;
  credential: { ciphertext: Buffer; keyId: string };
}

/**
 * Inserts with the user row locked, so concurrent creates can't pass the per-user limit.
 * Duplicate (user, zone, repo) → ConflictError.
 */
export async function insertProject(db: Database, p: NewProject, now: Date): Promise<Project> {
  try {
    return await db.transaction().execute(async (trx) => {
      const u = await trx.selectFrom('users').select('pro_until').where('id', '=', p.userId).forUpdate().executeTakeFirstOrThrow();
      assertUnderProjectLimit(await countProjectsForUser(trx, p.userId), planAt(u.pro_until, now));
      const row = await trx
        .insertInto('projects')
        .values({
          id: p.id,
          user_id: p.userId,
          name: p.name,
          provider: p.provider,
          cf_zone_id: p.cfZoneId,
          hostnames: p.hostnames,
          github_installation_id: p.githubInstallationId,
          github_repo: p.githubRepo,
          github_default_branch: p.githubDefaultBranch,
          credential_ciphertext: p.credential.ciphertext,
          credential_key_id: p.credential.keyId,
        })
        .returning(PROJECT_COLUMNS)
        .executeTakeFirstOrThrow();
      return toProject(row);
    });
  } catch (err) {
    if ((err as { code?: string }).code === '23505') throw new ConflictError('A project for this zone and repository already exists.');
    throw err;
  }
}
