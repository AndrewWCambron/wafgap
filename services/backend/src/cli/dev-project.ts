/**
 * Dev-only helpers for the M1 CLI. Pure or DB-only: no env, no network.
 */
import type { Database } from '../db/client.js';

const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);

/** True only for a postgres URL whose host is the local machine. */
export function isLocalDatabaseUrl(url: string): boolean {
  if (!URL.canParse(url)) return false;
  const u = new URL(url);
  return /^postgres(ql)?:$/.test(u.protocol) && LOCAL_HOSTS.has(u.hostname);
}

export const DEV_CLERK_USER_ID = 'dev_local_user';
/** Obviously fake: real GitHub installation ids are positive. */
export const DEV_INSTALLATION_ID = -1;
export const DEV_REPO = 'dev/local';
/** The token comes from .env in dev and is never stored: the ciphertext column stays empty. */
export const DEV_TOKEN_KEY_ID = 'dev-env-not-stored';

/** Creates (or reuses) the dev user, a placeholder installation and a project for the zone. */
export async function ensureDevProject(
  db: Database,
  params: { zoneId: string; hostnames: string[] },
): Promise<string> {
  return db.transaction().execute(async (trx) => {
    const user = await trx
      .insertInto('users')
      .values({ clerk_user_id: DEV_CLERK_USER_ID })
      .onConflict((oc) => oc.column('clerk_user_id').doUpdateSet({ clerk_user_id: DEV_CLERK_USER_ID }))
      .returning('id')
      .executeTakeFirstOrThrow();

    await trx
      .insertInto('github_installations')
      .values({ user_id: user.id, installation_id: DEV_INSTALLATION_ID, account_login: 'dev-local', account_type: 'User' })
      .onConflict((oc) => oc.column('installation_id').doNothing())
      .execute();

    const project = await trx
      .insertInto('projects')
      .values({
        user_id: user.id,
        name: 'dev',
        provider: 'cloudflare',
        cf_zone_id: params.zoneId,
        credential_ciphertext: Buffer.alloc(0),
        credential_key_id: DEV_TOKEN_KEY_ID,
        github_installation_id: DEV_INSTALLATION_ID,
        github_repo: DEV_REPO,
        hostnames: params.hostnames,
      })
      .onConflict((oc) =>
        oc.columns(['user_id', 'cf_zone_id', 'github_repo']).doUpdateSet((eb) => ({ hostnames: eb.ref('excluded.hostnames') })),
      )
      .returning('id')
      .executeTakeFirstOrThrow();
    return project.id;
  });
}
