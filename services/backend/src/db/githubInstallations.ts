import type { Database } from './client.js';

/**
 * Webhook-driven: suspend/uninstall mark the installation, unsuspend clears the mark. Only
 * installations already linked to a user are touched; nothing is deleted (DECISIONS #33).
 */
export async function setInstallationSuspended(db: Database, installationId: number, at: Date | null): Promise<number> {
  const r = await db
    .updateTable('github_installations')
    .set({ suspended_at: at, updated_at: new Date() })
    .where('installation_id', '=', installationId)
    .executeTakeFirst();
  return Number(r.numUpdatedRows);
}

export class InstallationOwnedError extends Error {
  override readonly name = 'InstallationOwnedError';
}

/**
 * Links an installation to a user. Refuses one already linked to someone else. Callers must have
 * verified that the user controls it (PR 2: OAuth + GET /user/installations; dev: local only).
 */
export async function linkInstallation(
  db: Database,
  userId: string,
  i: { installationId: number; accountLogin: string; accountType: 'User' | 'Organization'; suspendedAt: Date | null },
): Promise<void> {
  const row = await db
    .insertInto('github_installations')
    .values({
      user_id: userId,
      installation_id: i.installationId,
      account_login: i.accountLogin,
      account_type: i.accountType,
      suspended_at: i.suspendedAt,
    })
    .onConflict((oc) =>
      oc.column('installation_id').doUpdateSet({ account_login: i.accountLogin, account_type: i.accountType, suspended_at: i.suspendedAt, updated_at: new Date() }).where('github_installations.user_id', '=', userId),
    )
    .returning('id')
    .executeTakeFirst();
  if (!row) throw new InstallationOwnedError('installation is linked to another user');
}

export interface LinkedInstallation {
  installationId: number;
  accountLogin: string;
  accountType: 'User' | 'Organization';
  suspendedAt: Date | null;
}

const COLS = ['installation_id', 'account_login', 'account_type', 'suspended_at'] as const;
const toLinked = (r: { installation_id: number; account_login: string; account_type: string; suspended_at: Date | null }): LinkedInstallation => ({
  installationId: r.installation_id,
  accountLogin: r.account_login,
  accountType: r.account_type as LinkedInstallation['accountType'],
  suspendedAt: r.suspended_at,
});

export async function listInstallationsForUser(db: Database, userId: string): Promise<LinkedInstallation[]> {
  const rows = await db.selectFrom('github_installations').select(COLS).where('user_id', '=', userId).where('installation_id', '>', 0).orderBy('created_at').execute();
  return rows.map(toLinked);
}

/** The installation-scoped equivalent of requireProject: another user's installation is null. */
export async function getInstallationForUser(db: Database, userId: string, installationId: number): Promise<LinkedInstallation | null> {
  const row = await db.selectFrom('github_installations').select(COLS).where('user_id', '=', userId).where('installation_id', '=', installationId).executeTakeFirst();
  return row ? toLinked(row) : null;
}
