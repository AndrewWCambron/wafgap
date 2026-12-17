import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { createDb } from '../src/db/client.js';
import { unsubscribeToken } from '../src/email/token.js';
import { seedUser, testApp } from './helpers/api.js';

const { db, destroy } = createDb('postgresql://postgres:postgres@127.0.0.1:54322/postgres');
const users: string[] = [];
const SECRET = 'u'.repeat(40);
const app = testApp(db, { emailUnsubscribeSecret: SECRET });
after(async () => {
  await app.close();
  if (users.length) await db.deleteFrom('users').where('id', 'in', users).execute();
  await destroy();
});

const enabled = async (id: string) => (await db.selectFrom('users').select('email_digest_enabled').where('id', '=', id).executeTakeFirstOrThrow()).email_digest_enabled;
const unsubscribe = (u: string, t: string, opts: { method?: 'POST' | 'GET'; form?: boolean } = {}) =>
  app.inject({
    method: opts.method ?? 'POST',
    url: `/email/unsubscribe?u=${encodeURIComponent(u)}&t=${encodeURIComponent(t)}`,
    ...(opts.form === false ? {} : { headers: { 'content-type': 'application/x-www-form-urlencoded' }, payload: 'List-Unsubscribe=One-Click' }),
  });

test('email digest is on by default', async () => {
  const a = await seedUser(db, users);
  assert.equal(await enabled(a.userId), true);
});

test('one-click unsubscribe (RFC 8058 form POST, no session) turns the digest off; idempotent', async () => {
  const a = await seedUser(db, users);
  const res = await unsubscribe(a.userId, unsubscribeToken(SECRET, a.userId));
  assert.equal(res.statusCode, 200);
  assert.deepEqual(res.json(), { ok: true });
  assert.equal(await enabled(a.userId), false);
  assert.equal((await unsubscribe(a.userId, unsubscribeToken(SECRET, a.userId), { form: false })).statusCode, 200, 'again, with no body');
  assert.equal((await unsubscribe(randomUUID(), unsubscribeToken(SECRET, randomUUID()))).statusCode, 400, 'token for another id');
});

test('SECURITY: unsubscribe needs a valid token for that user, and only changes that user', async () => {
  const a = await seedUser(db, users);
  const b = await seedUser(db, users);
  const tokenA = unsubscribeToken(SECRET, a.userId);
  for (const [u, t] of [
    [b.userId, tokenA], // a's token on b
    [a.userId, unsubscribeToken('w'.repeat(40), a.userId)], // forged with another key
    [a.userId, 'x'.repeat(43)],
    [a.userId, ''],
    ['not-a-uuid', tokenA],
  ] as const) {
    const res = await unsubscribe(u, t);
    assert.equal(res.statusCode, 400, `${u} ${t}`);
    assert.ok(!JSON.stringify(res.json()).includes(tokenA));
  }
  assert.equal(await enabled(a.userId), true);
  assert.equal(await enabled(b.userId), true);
  // A session doesn't help either: the token is the only authorization.
  assert.equal((await app.inject({ method: 'POST', url: `/email/unsubscribe?u=${b.userId}&t=${tokenA}`, headers: a.headers })).statusCode, 400);
});

test('SECURITY: GET never unsubscribes (mail scanners open links)', async () => {
  const a = await seedUser(db, users);
  const res = await unsubscribe(a.userId, unsubscribeToken(SECRET, a.userId), { method: 'GET', form: false });
  assert.ok([401, 404].includes(res.statusCode), String(res.statusCode)); // no GET route: the auth hook answers first
  assert.equal(await enabled(a.userId), true);
});

test('without the secret, the route does not exist', async () => {
  const bare = testApp(db);
  const a = await seedUser(db, users);
  assert.equal((await bare.inject({ method: 'POST', url: `/email/unsubscribe?u=${a.userId}&t=${unsubscribeToken(SECRET, a.userId)}` })).statusCode, 401);
  await bare.close();
  assert.equal(await enabled(a.userId), true);
});

test('settings: read and change your own email digest setting; two-user isolation', async () => {
  const a = await seedUser(db, users);
  const b = await seedUser(db, users);
  assert.deepEqual((await app.inject({ method: 'GET', url: '/me/settings', headers: a.headers })).json(), { emailDigest: true });
  const off = await app.inject({ method: 'PATCH', url: '/me/settings', headers: a.headers, payload: { emailDigest: false } });
  assert.deepEqual(off.json(), { emailDigest: false });
  assert.equal(await enabled(a.userId), false);
  assert.equal(await enabled(b.userId), true, "b's setting is untouched");
  const on = await app.inject({ method: 'PATCH', url: '/me/settings', headers: a.headers, payload: { emailDigest: true } });
  assert.equal(on.statusCode, 200);
  assert.equal(await enabled(a.userId), true);
});

test('SECURITY: settings need a session and reject unknown fields (no user id from the body)', async () => {
  const a = await seedUser(db, users);
  const b = await seedUser(db, users);
  assert.equal((await app.inject({ method: 'GET', url: '/me/settings' })).statusCode, 401);
  assert.equal((await app.inject({ method: 'PATCH', url: '/me/settings', payload: { emailDigest: false } })).statusCode, 401);
  const res = await app.inject({ method: 'PATCH', url: '/me/settings', headers: a.headers, payload: { emailDigest: false, userId: b.userId } });
  assert.equal(res.statusCode, 400);
  assert.equal((await app.inject({ method: 'PATCH', url: '/me/settings', headers: a.headers, payload: { emailDigest: 'no' } })).statusCode, 400);
  assert.equal(await enabled(b.userId), true);
  assert.equal(await enabled(a.userId), true);
});
