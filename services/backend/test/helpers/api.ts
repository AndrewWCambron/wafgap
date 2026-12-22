/**
 * Shared API test helpers: real RS256 Clerk-style session tokens from a throwaway key, an app
 * wired to the local DB, and a user + project seeder. Not a test file (the glob is test/*.test.ts).
 */
import { generateKeyPairSync, randomBytes, randomInt, randomUUID, sign } from 'node:crypto';
import { buildApp } from '../../src/api/app.js';
import { createClerkVerifier } from '../../src/auth/verify.js';
import type { Database } from '../../src/db/client.js';
import { DevTokenCipher } from '../../src/crypto/index.js';

/** The cipher seeded secrets (Slack webhook URLs) are encrypted with. */
export const TEST_CIPHER = new DevTokenCipher(randomBytes(32).toString('base64'));

export const ISSUER = 'https://test-instance.clerk.accounts.dev';
export const WEB = 'http://localhost:3000';
const keys = generateKeyPairSync('rsa', { modulusLength: 2048 });
const PUBLIC_PEM = keys.publicKey.export({ type: 'spki', format: 'pem' }).toString();
const b64 = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url');

export function sessionToken(sub: string): string {
  const now = Math.floor(Date.now() / 1000);
  const data = `${b64({ alg: 'RS256', typ: 'JWT', kid: 'ins_test', cat: 'cl_B7d4PD111AAA' })}.${b64({
    iss: ISSUER, azp: WEB, sub, sid: `sess_${randomUUID().slice(0, 8)}`, iat: now - 10, nbf: now - 10, exp: now + 300,
  })}`;
  return `${data}.${sign('sha256', Buffer.from(data), keys.privateKey).toString('base64url')}`;
}

export function testApp(db: Database, extra: Omit<Parameters<typeof buildApp>[0], 'db' | 'verifier'> = {}) {
  return buildApp({ db, verifier: createClerkVerifier({ jwtKey: PUBLIC_PEM, issuer: ISSUER, authorizedParties: [WEB] }), ...extra });
}

export interface SeededUser {
  clerkId: string;
  userId: string;
  headers: { authorization: string };
}

export async function seedUser(db: Database, created: string[]): Promise<SeededUser> {
  const clerkId = `user_t${randomUUID().replace(/-/g, '')}`;
  const u = await db.insertInto('users').values({ clerk_user_id: clerkId }).returning('id').executeTakeFirstOrThrow();
  created.push(u.id);
  return { clerkId, userId: u.id, headers: { authorization: `Bearer ${sessionToken(clerkId)}` } };
}

export async function seedProject(db: Database, userId: string, over: { slack?: string } = {}): Promise<string> {
  const installationId = randomInt(1_000_000, 2 ** 47);
  await db.insertInto('github_installations').values({ user_id: userId, installation_id: installationId, account_login: 'me', account_type: 'User' }).execute();
  const p = await db
    .insertInto('projects')
    .values({
      user_id: userId,
      name: 'seed',
      provider: 'cloudflare',
      // Its own zone: Free analyses are also limited per zone (DECISIONS #66).
      cf_zone_id: randomUUID().replaceAll('-', ''),
      credential_ciphertext: Buffer.from('CIPHERTEXT-BYTES-SHOULD-NOT-LEAK'),
      credential_key_id: 'dev:v1',
      github_installation_id: installationId,
      github_repo: `me/r-${randomUUID().slice(0, 8)}`,
      hostnames: ['seed.example.com'],
    })
    .returning('id')
    .executeTakeFirstOrThrow();
  if (over.slack) {
    // Stored the way the API stores it: encrypted, bound to this project (DECISIONS #53).
    const s = await TEST_CIPHER.encrypt(over.slack, { projectId: p.id, purpose: 'slack-webhook' });
    await db.updateTable('projects').set({ slack_webhook_ciphertext: s.ciphertext, slack_webhook_key_id: s.keyId }).where('id', '=', p.id).execute();
  }
  return p.id;
}
