import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac, generateKeyPairSync, randomInt, randomUUID, sign, type KeyObject } from 'node:crypto';
import { sql } from 'kysely';
import { ApiErrorSchema, MeResponseSchema } from '@wafgap/shared';
import { buildApp, loggerOptions } from '../src/api/app.js';
import { requireProject } from '../src/auth/requireProject.js';
import { createClerkVerifier } from '../src/auth/verify.js';
import { loadApiConfig } from '../src/config.js';
import { createDb } from '../src/db/client.js';
import { NotFoundError } from '../src/errors.js';

/** Needs the local Supabase DB (`pnpm db:start`). Tokens are real RS256 JWTs from a throwaway key. */
const LOCAL_URL = 'postgresql://postgres:postgres@127.0.0.1:54322/postgres';
const { db, destroy } = createDb(LOCAL_URL);
const createdClerkIds: string[] = [];

before(async () => {
  try {
    await sql`select 1`.execute(db);
  } catch {
    throw new Error('Local database not reachable at 127.0.0.1:54322. Run `pnpm db:start` (Docker must be running).');
  }
});
after(async () => {
  if (createdClerkIds.length) await db.deleteFrom('users').where('clerk_user_id', 'in', createdClerkIds).execute();
  await destroy();
});

const ISSUER = 'https://test-instance.clerk.accounts.dev';
const WEB = 'http://localhost:3000';
const keys = generateKeyPairSync('rsa', { modulusLength: 2048 });
const otherKeys = generateKeyPairSync('rsa', { modulusLength: 2048 });
const PUBLIC_PEM = keys.publicKey.export({ type: 'spki', format: 'pem' }).toString();

const b64 = (v: unknown) => Buffer.from(typeof v === 'string' ? v : JSON.stringify(v)).toString('base64url');

function jwt(claims: Record<string, unknown> = {}, opts: { key?: KeyObject; header?: Record<string, unknown>; hs256Secret?: string } = {}) {
  const now = Math.floor(Date.now() / 1000);
  // `cat`: Clerk marks session tokens with this header category; verifyToken rejects others.
  const header = { alg: opts.hs256Secret ? 'HS256' : 'RS256', typ: 'JWT', kid: 'ins_test', cat: 'cl_B7d4PD111AAA', ...opts.header };
  const payload = { iss: ISSUER, azp: WEB, sub: 'user_alice', sid: 'sess_1', iat: now - 10, nbf: now - 10, exp: now + 60, ...claims };
  const data = `${b64(header)}.${b64(payload)}`;
  if (header.alg === 'none') return `${data}.`;
  const sig = opts.hs256Secret
    ? createHmac('sha256', opts.hs256Secret).update(data).digest()
    : sign('sha256', Buffer.from(data), opts.key ?? keys.privateKey);
  return `${data}.${sig.toString('base64url')}`;
}

function newClerkId() {
  const id = `user_test${randomUUID().replace(/-/g, '')}`;
  createdClerkIds.push(id);
  return id;
}

function app(logs?: string[]) {
  return buildApp({
    db,
    verifier: createClerkVerifier({ jwtKey: PUBLIC_PEM, issuer: ISSUER, authorizedParties: [WEB] }),
    logger: logs ? loggerOptions('info', { write: (m) => void logs.push(m) }) : false,
  });
}

const auth = (token: string) => ({ authorization: `Bearer ${token}` });

test('GET /health is public', async () => {
  const res = await app().inject({ method: 'GET', url: '/health' });
  assert.equal(res.statusCode, 200);
  assert.deepEqual(res.json(), { ok: true });
});

test('GET /me with a valid session token creates the user once', async () => {
  const a = app();
  const sub = newClerkId();
  const r1 = await a.inject({ method: 'GET', url: '/me', headers: auth(jwt({ sub })) });
  assert.equal(r1.statusCode, 200, r1.body);
  const me = MeResponseSchema.parse(r1.json());
  assert.equal(me.githubLogin, null);
  const r2 = await a.inject({ method: 'GET', url: '/me', headers: auth(jwt({ sub, sid: 'sess_2' })) });
  assert.equal(r2.json().id, me.id);
  const rows = await db.selectFrom('users').select('id').where('clerk_user_id', '=', sub).execute();
  assert.equal(rows.length, 1);
});

test('SECURITY: every bad token is the same 401', async () => {
  const now = Math.floor(Date.now() / 1000);
  const cases: Array<[string, Record<string, string>]> = [
    ['no header', {}],
    ['basic scheme', { authorization: 'Basic dXNlcjpwYXNz' }],
    ['garbage', { authorization: 'Bearer not-a-jwt' }],
    ['bearer without space', { authorization: `Bearer${jwt()}` }],
    ['cookie only', { cookie: `__session=${jwt()}` }],
    ['expired', auth(jwt({ exp: now - 600, iat: now - 1200, nbf: now - 1200 }))],
    ['not yet valid', auth(jwt({ nbf: now + 600, iat: now }))],
    ['other key', auth(jwt({}, { key: otherKeys.privateKey }))],
    ['alg none', auth(jwt({}, { header: { alg: 'none' } }))],
    ['HS256 with the public key as secret', auth(jwt({}, { hs256Secret: PUBLIC_PEM }))],
    ['wrong azp', auth(jwt({ azp: 'https://evil.example' }))],
    ['missing azp', auth(jwt({ azp: undefined }))],
    ['wrong issuer', auth(jwt({ iss: 'https://other.clerk.accounts.dev' }))],
    ['no session id', auth(jwt({ sid: undefined }))],
    ['not a user subject', auth(jwt({ sub: 'org_123' }))],
    ['M2M token category', auth(jwt({}, { header: { cat: 'cl_B7d4PD333AAA' } }))],
    ['tampered payload', auth(jwt().replace(/\.[^.]+\./, `.${b64({ iss: ISSUER, azp: WEB, sub: 'user_mallory', sid: 's', exp: now + 60 })}.`))],
    ['huge token', auth(`${'a'.repeat(9000)}.b.c`)],
  ];
  const a = app();
  const bodies = new Set<string>();
  for (const [name, headers] of cases) {
    const res = await a.inject({ method: 'GET', url: '/me', headers });
    assert.equal(res.statusCode, 401, name);
    ApiErrorSchema.parse(res.json());
    bodies.add(res.body);
  }
  assert.deepEqual([...bodies], ['{"error":{"code":"unauthorized","message":"Authentication required."}}']);
  const mallory = await db.selectFrom('users').select('id').where('clerk_user_id', 'in', ['user_mallory', 'org_123']).execute();
  assert.deepEqual(mallory, [], 'no user created from a bad token');
});

test('unknown routes: 401 without a token, JSON 404 with one', async () => {
  const a = app();
  assert.equal((await a.inject({ method: 'GET', url: '/nope' })).statusCode, 401);
  const res = await a.inject({ method: 'GET', url: '/nope', headers: auth(jwt({ sub: newClerkId() })) });
  assert.equal(res.statusCode, 404);
  assert.deepEqual(res.json(), { error: { code: 'not_found', message: 'Not found.' } });
});

test('errors: internal errors leak nothing; bad JSON and big bodies are 4xx', async () => {
  const a = app();
  a.get('/boom', async () => {
    throw new Error('secret detail: postgres://user:pw@host');
  });
  a.post('/echo', async (req) => req.body);
  const headers = auth(jwt({ sub: newClerkId() }));
  const boom = await a.inject({ method: 'GET', url: '/boom', headers });
  assert.equal(boom.statusCode, 500);
  assert.deepEqual(boom.json(), { error: { code: 'internal_error', message: 'Internal error.' } });
  assert.ok(!boom.body.includes('secret') && !boom.body.includes('at '));

  const bad = await a.inject({ method: 'POST', url: '/echo', headers: { ...headers, 'content-type': 'application/json' }, payload: '{nope' });
  assert.equal(bad.statusCode, 400);
  assert.equal(bad.json().error.code, 'bad_request');

  const big = await a.inject({
    method: 'POST',
    url: '/echo',
    headers: { ...headers, 'content-type': 'application/json' },
    payload: JSON.stringify({ x: 'a'.repeat(70_000) }),
  });
  assert.equal(big.statusCode, 413);
  assert.equal(big.json().error.code, 'payload_too_large');
});

test('SECURITY: logs never contain the bearer token or an apiToken', async () => {
  const logs: string[] = [];
  const a = app(logs);
  a.post('/log-body', async (req) => {
    req.log.info({ body: req.body }, 'body received');
    return { ok: true };
  });
  const token = jwt({ sub: newClerkId() });
  await a.inject({
    method: 'POST',
    url: '/log-body?x=1',
    headers: { ...auth(token), 'content-type': 'application/json' },
    payload: { provider: 'cloudflare', cloudflare: { zoneId: 'z', apiToken: 'cf-SECRET-token-123' } },
  });
  await a.inject({ method: 'GET', url: '/me', headers: auth(`${token}x`) }); // 401 path
  const all = logs.join('\n');
  assert.ok(logs.length > 0);
  assert.ok(!all.includes(token.split('.')[2]!), 'no bearer token');
  assert.ok(!all.includes('cf-SECRET-token-123'), 'no apiToken');
  assert.ok(all.includes('[REDACTED]'));
  assert.ok(!/remoteAddress|127\.0\.0\.1/.test(all), 'no client IP');
});

async function createProjectFor(clerkUserId: string): Promise<{ userId: string; projectId: string }> {
  const user = await db.insertInto('users').values({ clerk_user_id: clerkUserId }).returning('id').executeTakeFirstOrThrow();
  const installationId = randomInt(1_000_000, 2 ** 47);
  await db
    .insertInto('github_installations')
    .values({ user_id: user.id, installation_id: installationId, account_login: 'me', account_type: 'User' })
    .execute();
  const p = await db
    .insertInto('projects')
    .values({
      user_id: user.id,
      name: 'iso',
      provider: 'cloudflare',
      cf_zone_id: 'd'.repeat(32),
      credential_ciphertext: Buffer.from('ciphertext'),
      credential_key_id: 'k',
      github_installation_id: installationId,
      github_repo: `me/r-${randomUUID().slice(0, 8)}`,
      hostnames: ['iso.example.com'],
    })
    .returning('id')
    .executeTakeFirstOrThrow();
  return { userId: user.id, projectId: p.id };
}

test('SECURITY: requireProject: owner only; other user, missing and malformed ids are the same 404', async () => {
  const alice = await createProjectFor(newClerkId());
  const bob = await createProjectFor(newClerkId());

  const p = await requireProject(db, alice.userId, alice.projectId);
  assert.equal(p.id, alice.projectId);
  assert.ok(!Object.keys(p).some((k) => /credential|cipher/i.test(k)), 'no credential columns');

  for (const [userId, projectId] of [
    [bob.userId, alice.projectId],
    [alice.userId, bob.projectId],
    [alice.userId, randomUUID()],
    [alice.userId, 'not-a-uuid'],
    [alice.userId, `${alice.projectId}' or '1'='1`],
  ] as const) {
    await assert.rejects(requireProject(db, userId, projectId), (e: unknown) => e instanceof NotFoundError && e.message === 'project not found');
  }
});

test('SECURITY: through HTTP, another user\'s project is a 404 identical to a missing one', async () => {
  const aliceClerk = newClerkId();
  const bobClerk = newClerkId();
  const alice = await createProjectFor(aliceClerk);
  await createProjectFor(bobClerk);
  const a = app();
  a.get<{ Params: { id: string } }>('/projects/:id/probe', async (req) => {
    const project = await requireProject(db, req.auth!.userId, req.params.id);
    return { id: project.id };
  });
  const own = await a.inject({ method: 'GET', url: `/projects/${alice.projectId}/probe`, headers: auth(jwt({ sub: aliceClerk })) });
  assert.equal(own.statusCode, 200);
  const other = await a.inject({ method: 'GET', url: `/projects/${alice.projectId}/probe`, headers: auth(jwt({ sub: bobClerk })) });
  const missing = await a.inject({ method: 'GET', url: `/projects/${randomUUID()}/probe`, headers: auth(jwt({ sub: bobClerk })) });
  assert.equal(other.statusCode, 404);
  assert.equal(other.body, missing.body);
});

test('loadApiConfig: validates Clerk settings without echoing values', () => {
  const env = {
    DATABASE_URL: LOCAL_URL,
    CLERK_JWT_KEY: PUBLIC_PEM.replace(/\n/g, '\\n'),
    CLERK_ISSUER: ISSUER,
    CLERK_AUTHORIZED_PARTIES: `${WEB}, https://app.wafgap.com`,
  };
  const c = loadApiConfig(env);
  assert.equal(c.CLERK_JWT_KEY, PUBLIC_PEM.trim(), 'one-line \\n escapes are unescaped');
  assert.deepEqual(c.CLERK_AUTHORIZED_PARTIES, [WEB, 'https://app.wafgap.com']);
  assert.equal(c.PORT, 4000);
  for (const [k, v] of [
    ['CLERK_JWT_KEY', 'sk_live_SECRETVALUE'],
    ['CLERK_ISSUER', 'http://insecure.clerk.accounts.dev'],
    ['CLERK_AUTHORIZED_PARTIES', 'http://localhost:3000/path'],
    ['CLERK_AUTHORIZED_PARTIES', ''],
  ] as const) {
    assert.throws(() => loadApiConfig({ ...env, [k]: v }), (e: Error) => e.message.includes(k) && !e.message.includes('SECRETVALUE'), k);
  }
});

test('loadApiConfig: Stripe variables are all or none, need APP_URL, never echo values; sk_ refused in production', () => {
  const env = {
    DATABASE_URL: LOCAL_URL,
    CLERK_JWT_KEY: PUBLIC_PEM.replace(/\n/g, '\\n'),
    CLERK_ISSUER: ISSUER,
    CLERK_AUTHORIZED_PARTIES: WEB,
  };
  const stripe = {
    STRIPE_SECRET_KEY: 'rk_test_SECRETVALUE0123456789',
    STRIPE_WEBHOOK_SECRET: 'whsec_SECRETVALUE0123456789',
    STRIPE_PRICE_ID: 'price_1AbcDEF',
    APP_URL: 'http://localhost:3000',
  };
  assert.equal(loadApiConfig(env).STRIPE_SECRET_KEY, undefined, 'none: billing off');
  assert.equal(loadApiConfig({ ...env, ...stripe }).STRIPE_PRICE_ID, 'price_1AbcDEF');
  // DECISIONS #67: keys without a price is valid (Pro closed to new subscribers), so the API starts.
  const { STRIPE_PRICE_ID, ...closed } = stripe;
  assert.equal(loadApiConfig({ ...env, ...closed }).STRIPE_PRICE_ID, undefined);
  const bad: Array<[Record<string, string>, string]> = [
    [{ STRIPE_SECRET_KEY: stripe.STRIPE_SECRET_KEY }, 'STRIPE_WEBHOOK_SECRET'],
    [{ STRIPE_PRICE_ID, APP_URL: stripe.APP_URL }, 'STRIPE_SECRET_KEY'],
    [{ ...stripe, APP_URL: '' }, 'APP_URL'],
    [{ ...stripe, STRIPE_SECRET_KEY: 'pk_test_SECRETVALUE0123456789' }, 'STRIPE_SECRET_KEY'],
    [{ ...stripe, STRIPE_WEBHOOK_SECRET: 'SECRETVALUE0123456789' }, 'STRIPE_WEBHOOK_SECRET'],
    [{ ...stripe, STRIPE_PRICE_ID: 'prod_SECRETVALUE' }, 'STRIPE_PRICE_ID'],
  ];
  for (const [extra, key] of bad) {
    const e2 = { ...env, ...extra } as Record<string, string | undefined>;
    if (e2.APP_URL === '') delete e2.APP_URL;
    assert.throws(() => loadApiConfig(e2), (e: Error) => e.message.includes(key) && !e.message.includes('SECRETVALUE'), key);
  }
  const prod = { ...env, ...stripe, NODE_ENV: 'production', GITHUB_APP_WEBHOOK_SECRET: 'w'.repeat(30), QUEUE_URL: 'https://sqs.us-east-1.amazonaws.com/1/q' };
  assert.throws(
    () => loadApiConfig({ ...prod, STRIPE_SECRET_KEY: 'sk_live_SECRETVALUE0123456789' }),
    (e: Error) => /STRIPE_SECRET_KEY: use a restricted key/.test(e.message) && !e.message.includes('SECRETVALUE'),
  );
});
