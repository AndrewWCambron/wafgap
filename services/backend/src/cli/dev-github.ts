/**
 * Dev-only (M3): check the GitHub App end to end against a real installation.
 *
 *   pnpm --filter @wafgap/backend dev:github -- --installation <id> --repo owner/name [--branch main] [--file path] [--link]
 *
 * Prints the installation's account, the branch HEAD, the tree size and the first lines of a file.
 * Never prints tokens or the key. --link attaches the installation to the dev user in the LOCAL
 * database (refuses any other), so local jobs can read the repo.
 */
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { loadGitHubAppConfig } from '../config.js';
import { createDb } from '../db/client.js';
import { linkInstallation } from '../db/githubInstallations.js';
import { createGitHubClient, GitHubApiError } from '../github/client.js';
import { DEV_CLERK_USER_ID, isLocalDatabaseUrl } from './dev-project.js';

const { values } = parseArgs({
  args: process.argv.slice(2).filter((a) => a !== '--'),
  options: {
    installation: { type: 'string' },
    repo: { type: 'string' },
    branch: { type: 'string', default: 'main' },
    file: { type: 'string' },
    link: { type: 'boolean', default: false },
  },
});
const installationId = Number(values.installation);
if (!Number.isSafeInteger(installationId) || installationId <= 0 || !values.repo) {
  console.error('Usage: dev:github -- --installation <id> --repo owner/name [--branch main] [--file path] [--link]');
  process.exit(2);
}

process.loadEnvFile(fileURLToPath(new URL('../../../../.env', import.meta.url)));
const config = loadGitHubAppConfig();
const gh = createGitHubClient({ appId: config.GITHUB_APP_CLIENT_ID, privateKey: config.GITHUB_APP_PRIVATE_KEY });

try {
  const inst = await gh.getInstallation(installationId);
  if (!inst) {
    console.error(`Installation ${installationId} not found for this app.`);
    process.exit(1);
  }
  console.log(`installation ${inst.id}: ${inst.accountType} ${inst.accountLogin}${inst.suspendedAt ? ' (SUSPENDED)' : ''}`);

  const sha = await gh.getHeadSha(installationId, values.repo, values.branch!);
  if (!sha) {
    console.error(`Branch ${values.branch} not found in ${values.repo}.`);
    process.exit(1);
  }
  console.log(`${values.repo}@${values.branch}: ${sha}`);
  const tree = await gh.getTree(installationId, values.repo, sha);
  console.log(`tree: ${tree.files.length} files${tree.truncated ? ' (truncated)' : ''}${tree.skipped ? `, ${tree.skipped} unsafe paths skipped` : ''}`);

  if (values.file) {
    const text = await gh.getFileAtRef(installationId, values.repo, values.file, sha);
    if (text === null) console.log(`${values.file}: not found at ${sha.slice(0, 7)}`);
    else console.log(`--- ${values.file} (first 10 lines) ---\n${text.split('\n').slice(0, 10).join('\n')}`);
  }

  if (values.link) {
    if (!isLocalDatabaseUrl(config.DATABASE_URL)) {
      console.error('--link only writes to the local database.');
      process.exit(1);
    }
    const { db, destroy } = createDb(config.DATABASE_URL);
    try {
      const user = await db
        .insertInto('users')
        .values({ clerk_user_id: DEV_CLERK_USER_ID })
        .onConflict((oc) => oc.column('clerk_user_id').doUpdateSet({ clerk_user_id: DEV_CLERK_USER_ID }))
        .returning('id')
        .executeTakeFirstOrThrow();
      await linkInstallation(db, user.id, { installationId, accountLogin: inst.accountLogin, accountType: inst.accountType, suspendedAt: inst.suspendedAt });
      console.log(`linked installation ${installationId} to the dev user (local DB).`);
    } finally {
      await destroy();
    }
  }
} catch (err) {
  if (err instanceof GitHubApiError) {
    console.error(`GitHub error (${err.kind}): ${err.message}`);
    if (err.status === 401) console.error('Check GITHUB_APP_CLIENT_ID and GITHUB_APP_PRIVATE_KEY.');
    if (err.status === 422 || err.status === 403) console.error('Is the app installed on this repo, with Contents: Read?');
    process.exit(1);
  }
  throw err;
}
