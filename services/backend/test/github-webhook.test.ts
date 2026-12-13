import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac, randomInt } from 'node:crypto';
import { createDb } from '../src/db/client.js';
import { linkInstallation, InstallationOwnedError } from '../src/db/githubInstallations.js';
import { loadApiConfig } from '../src/config.js';
import { seedUser, testApp } from './helpers/api.js';

/** Needs the local Supabase DB (`pnpm db:start`). */
const { db, destroy } = createDb('postgresql://postgres:postgres@127.0.0.1:54322/postgres');
const users: string[] = [];
const SECRET = 'test-webhook-secret-0123456789abcdef';
const app = testApp(db, { githubWebhookSecret: SECRET });

after(async () => {
  if (users.length) await db.deleteFrom('users').where('id', 'in', users).execute();
  await destroy();
});

const sign = (body: string | Buffer, secret = SECRET) => `sha256=${createHmac('sha256', secret).update(body).digest('hex')}`;

function post(body: string | Buffer, headers: Record<string, string>) {
  return app.inject({ method: 'POST', url: '/github/webhook', payload: body, headers: { 'content-type': 'application/json', 'x-github-event': 'installation', ...headers } });
}

async function seedInstallation() {
  const u = await seedUser(db, users);
  const installationId = randomInt(1_000_000, 2 ** 47);
  await db.insertInto('github_installations').values({ user_id: u.userId, installation_id: installationId, account_login: 'acme', account_type: 'User' }).execute();
  return { ...u, installationId };
}
const suspendedAt = async (id: number) =>
  (await db.selectFrom('github_installations').select('suspended_at').where('installation_id', '=', id).executeTakeFirstOrThrow()).suspended_at;

test('SECURITY: bad or missing signatures are 401 and change nothing, even with invalid JSON', async () => {
  const { installationId } = await seedInstallation();
  const body = JSON.stringify({ action: 'suspend', installation: { id: installationId } });
  const tampered = body.replace('suspend', 'suspenD');
  const cases: Array<[string, Record<string, string>]> = [
    [body, {}],
    [body, { 'x-hub-signature-256': sign(body, 'wrong-secret-0123456789abcdef') }],
    [tampered, { 'x-hub-signature-256': sign(body) }],
    [body, { 'x-hub-signature-256': sign(body).replace('sha256=', 'sha1=') }],
    [body, { 'x-hub-signature-256': sign(body).slice(0, -2) }],
    [body, { 'x-hub-signature-256': sign(body).toUpperCase() }],
    [body, { 'x-hub-signature-256': `${sign(body)}00` }],
    ['{not json', { 'x-hub-signature-256': sign(body) }],
    [body, { 'x-hub-signature-256': `sha256=${'0'.repeat(64)}` }],
  ];
  for (const [payload, headers] of cases) {
    const res = await post(payload, headers);
    assert.equal(res.statusCode, 401, JSON.stringify(headers));
    assert.deepEqual(res.json(), { error: { code: 'unauthorized', message: 'Authentication required.' } });
  }
  assert.equal(await suspendedAt(installationId), null);
});

test('signature is over the raw bytes: re-serialized JSON does not verify', async () => {
  const { installationId } = await seedInstallation();
  const raw = `{ "action" : "suspend",\n  "installation": {"id": ${installationId}} }`;
  const reserialized = JSON.stringify(JSON.parse(raw));
  assert.equal((await post(raw, { 'x-hub-signature-256': sign(reserialized) })).statusCode, 401);
  assert.equal((await post(raw, { 'x-hub-signature-256': sign(raw) })).statusCode, 204);
  assert.ok(await suspendedAt(installationId));
});

test('installation events: suspend/deleted mark, unsuspend clears, unknown ids and events ignored', async () => {
  const { installationId } = await seedInstallation();
  const send = async (action: string, extra: Record<string, unknown> = {}, event = 'installation', id = installationId) => {
    const body = JSON.stringify({ action, installation: { id, ...extra } });
    return post(body, { 'x-hub-signature-256': sign(body), 'x-github-event': event });
  };
  assert.equal((await send('suspend', { suspended_at: '2026-12-01T00:00:00Z' })).statusCode, 204);
  assert.deepEqual(await suspendedAt(installationId), new Date('2026-12-01T00:00:00Z'));
  assert.equal((await send('unsuspend')).statusCode, 204);
  assert.equal(await suspendedAt(installationId), null);
  assert.equal((await send('deleted')).statusCode, 204);
  assert.ok(await suspendedAt(installationId), 'deleted marks, never deletes');
  assert.equal((await db.selectFrom('github_installations').select('id').where('installation_id', '=', installationId).execute()).length, 1);
  await send('unsuspend');

  assert.equal((await send('created')).statusCode, 204);
  assert.equal((await send('suspend', {}, 'installation_repositories')).statusCode, 204);
  assert.equal((await send('suspend', {}, 'push')).statusCode, 204);
  assert.equal(await suspendedAt(installationId), null, 'only installation events act');
  assert.equal((await send('suspend', {}, 'installation', 999_999_999_999)).statusCode, 204, 'unknown installation: no-op');

  const odd = JSON.stringify({ action: 'suspend', installation: { id: 'x' } });
  assert.equal((await post(odd, { 'x-hub-signature-256': sign(odd) })).statusCode, 400);
});

test('webhook body limit; without a secret there is no public webhook route', async () => {
  const big = Buffer.alloc(1024 * 1024 + 1, 0x20);
  assert.equal((await post(big, { 'x-hub-signature-256': sign(big) })).statusCode, 413);
  const noSecret = testApp(db);
  const res = await noSecret.inject({ method: 'POST', url: '/github/webhook', payload: '{}', headers: { 'content-type': 'application/json' } });
  assert.equal(res.statusCode, 401, 'not registered: falls through to the authenticated not-found path');
  assert.throws(
    () => loadApiConfig({ NODE_ENV: 'production', DATABASE_URL: 'postgresql://u:p@db.example/x', CLERK_JWT_KEY: '-----BEGIN PUBLIC KEY-----x-----END PUBLIC KEY-----', CLERK_ISSUER: 'https://x.example', CLERK_AUTHORIZED_PARTIES: 'https://app.example' }),
    /GITHUB_APP_WEBHOOK_SECRET: required in production/,
  );
});

test('linkInstallation refuses an installation linked to another user', async () => {
  const { installationId } = await seedInstallation();
  const bob = await seedUser(db, users);
  await assert.rejects(linkInstallation(db, bob.userId, { installationId, accountLogin: 'bob', accountType: 'User', suspendedAt: null }), InstallationOwnedError);
  const row = await db.selectFrom('github_installations').select(['account_login']).where('installation_id', '=', installationId).executeTakeFirstOrThrow();
  assert.equal(row.account_login, 'acme');
});
