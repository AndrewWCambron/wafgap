import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomInt } from 'node:crypto';
import { GitHubInstallationListSchema, InstallationRepositoryListSchema, LinkInstallationsResponseSchema } from '@wafgap/shared';
import { loggerOptions } from '../src/api/app.js';
import { createDb } from '../src/db/client.js';
import { createGitHubClient } from '../src/github/client.js';
import { createGitHubOAuth, MAX_ORG_CHECKS, STATE_TTL_MS } from '../src/github/oauth.js';
import { loadApiConfig } from '../src/config.js';
import { seedUser, testApp, type SeededUser } from './helpers/api.js';

/** Needs the local Supabase DB (`pnpm db:start`). */
const { db, destroy } = createDb('postgresql://postgres:postgres@127.0.0.1:54322/postgres');
const users: string[] = [];
after(async () => {
  if (users.length) await db.deleteFrom('users').where('id', 'in', users).execute();
  await destroy();
});

const PEM = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();
const CLIENT_SECRET = 'CLIENTSECRET-0123456789abcdef0123456789';
const USER_TOKEN = 'ghu_USERTOKENSHOULDNEVERLEAK0123456789';
const INST_TOKEN = 'ghs_INSTALLATIONTOKENSHOULDNEVERLEAK0123';
const CODE = 'abc123CODE';
const REDIRECT = 'http://localhost:3000/github/callback';

interface Inst { id: number; account: { id: number; login: string; type: 'User' | 'Organization' }; suspended_at?: string | null }

/** Fake github.com + api.github.com. */
/** Org membership responses by org login: a status code, or the membership body (200). Default 404. */
type Membership = number | { state: string; role: string; organization: { id: number } };
function fakeGitHub(opts: { ghUserId: number; installations: Inst[]; tokenResponse?: unknown; userStatus?: number; memberships?: Record<string, Membership> }) {
  const calls: Array<{ url: string; body?: string; auth?: string }> = [];
  const fetchFn = (async (input: string | URL, init?: RequestInit) => {
    const u = new URL(String(input));
    const headers = (init?.headers ?? {}) as Record<string, string>;
    calls.push({ url: u.pathname + u.search, ...(typeof init?.body === 'string' ? { body: init.body } : {}), ...(headers.authorization ? { auth: headers.authorization } : {}) });
    if (u.pathname === '/login/oauth/access_token') return Response.json(opts.tokenResponse ?? { access_token: USER_TOKEN, token_type: 'bearer' });
    if (u.pathname === '/user') return opts.userStatus ? new Response(`{"message":"${USER_TOKEN}"}`, { status: opts.userStatus }) : Response.json({ id: opts.ghUserId, login: 'alice' });
    if (u.pathname === '/user/installations') {
      const page = Number(u.searchParams.get('page'));
      const slice = opts.installations.slice((page - 1) * 100, page * 100);
      return Response.json({ total_count: opts.installations.length, installations: slice });
    }
    const m = /^\/user\/memberships\/orgs\/([^/]+)$/.exec(u.pathname);
    if (m) {
      const r = opts.memberships?.[decodeURIComponent(m[1]!)] ?? 404;
      return typeof r === 'number' ? new Response(`{"message":"${USER_TOKEN}"}`, { status: r }) : Response.json(r);
    }
    if (/^\/app\/installations\/\d+\/access_tokens$/.test(u.pathname)) return Response.json({ token: INST_TOKEN, expires_at: new Date(Date.now() + 3600_000).toISOString() }, { status: 201 });
    if (u.pathname === '/installation/repositories') {
      return Response.json({ total_count: 2, repositories: [
        { full_name: 'alice/shop', default_branch: 'main', private: true },
        { full_name: 'alice/blog', default_branch: 'trunk', private: false },
      ] });
    }
    return new Response('{}', { status: 404 });
  }) as typeof fetch;
  return { calls, fetchFn };
}

function setup(gh: ReturnType<typeof fakeGitHub>, now = () => Date.now()) {
  const logs: string[] = [];
  const oauthOpts = { clientId: 'Iv23liTEST', clientSecret: CLIENT_SECRET, redirectUrl: REDIRECT, stateSecret: 's'.repeat(40), fetch: gh.fetchFn, now, retry: { sleep: async () => {}, maxAttempts: 2 } };
  const oauth = createGitHubOAuth(oauthOpts);
  const app = testApp(db, {
    github: { oauth, client: createGitHubClient({ appId: 'Iv23liTEST', privateKey: PEM, fetch: gh.fetchFn, retry: { sleep: async () => {}, maxAttempts: 2 } }) },
    logger: loggerOptions('info', { write: (m: string) => void logs.push(m) }),
  });
  return { app, logs, oauth };
}

async function startLink(app: ReturnType<typeof setup>['app'], u: SeededUser) {
  const res = await app.inject({ method: 'POST', url: '/github/authorize-url', headers: u.headers });
  assert.equal(res.statusCode, 200, res.body);
  const url = new URL(res.json().url);
  return { url, state: url.searchParams.get('state')! };
}
const link = (app: ReturnType<typeof setup>['app'], u: SeededUser, body: unknown) =>
  app.inject({ method: 'POST', url: '/github/installations', headers: u.headers, payload: body as object });

const newId = () => randomInt(1_000_000, 2 ** 47);

test('authorize URL: client id, redirect, state and S256 PKCE challenge', async () => {
  const alice = await seedUser(db, users);
  const { app } = setup(fakeGitHub({ ghUserId: 1, installations: [] }));
  const { url } = await startLink(app, alice);
  assert.equal(url.origin + url.pathname, 'https://github.com/login/oauth/authorize');
  assert.equal(url.searchParams.get('client_id'), 'Iv23liTEST');
  assert.equal(url.searchParams.get('redirect_uri'), REDIRECT);
  assert.equal(url.searchParams.get('code_challenge_method'), 'S256');
  assert.match(url.searchParams.get('code_challenge')!, /^[A-Za-z0-9_-]{43}$/);
  assert.equal((await app.inject({ method: 'POST', url: '/github/authorize-url' })).statusCode, 401);
});

test('links only the user\'s own account installations; sends the PKCE verifier; never leaks tokens', async () => {
  const alice = await seedUser(db, users);
  const own = newId(), org = newId(), other = newId(), suspended = newId();
  const gh = fakeGitHub({
    ghUserId: 501,
    installations: [
      { id: own, account: { id: 501, login: 'alice', type: 'User' } },
      { id: org, account: { id: 900, login: 'acme', type: 'Organization' } },
      { id: other, account: { id: 777, login: 'alice', type: 'User' } }, // same login, different account
      { id: suspended, account: { id: 501, login: 'alice', type: 'User' }, suspended_at: '2026-12-01T00:00:00Z' },
    ],
  });
  const { app, logs } = setup(gh);
  const { url, state } = await startLink(app, alice);
  const res = await link(app, alice, { code: CODE, state });
  assert.equal(res.statusCode, 200, res.body);
  const body = LinkInstallationsResponseSchema.parse(res.json());
  assert.deepEqual(body.linked.map((i) => [i.installationId, i.suspended]), [[own, false], [suspended, true]]);
  assert.deepEqual(body.skipped.map((s) => [s.installationId, s.reason]), [[org, 'not_org_admin'], [other, 'other_account']]);

  const exchange = new URLSearchParams(gh.calls.find((c) => c.url === '/login/oauth/access_token')!.body);
  assert.equal(exchange.get('code'), CODE);
  assert.equal(exchange.get('redirect_uri'), REDIRECT);
  assert.equal(createHash('sha256').update(exchange.get('code_verifier')!).digest('base64url'), url.searchParams.get('code_challenge'));
  assert.equal(gh.calls.find((c) => c.url === '/user')!.auth, `Bearer ${USER_TOKEN}`);

  const list = GitHubInstallationListSchema.parse((await app.inject({ method: 'GET', url: '/github/installations', headers: alice.headers })).json());
  assert.deepEqual(list.items.map((i) => i.installationId).sort(), [own, suspended].sort());

  const everything = res.body + logs.join('\n');
  for (const s of [USER_TOKEN, CLIENT_SECRET, CODE, state]) assert.ok(!everything.includes(s), `leaked ${s.slice(0, 8)}`);
});

test('SECURITY: bad, expired, foreign or replayed-by-another-user state is 400 with no GitHub call', async () => {
  const alice = await seedUser(db, users);
  const bob = await seedUser(db, users);
  let t = Date.now();
  const gh = fakeGitHub({ ghUserId: 1, installations: [] });
  const { app } = setup(gh, () => t);
  const { state } = await startLink(app, alice);
  const [payload, sig] = state.split('.');
  const forged = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(payload!, 'base64url').toString()), u: bob.userId })).toString('base64url');

  const cases: Array<[SeededUser, string]> = [
    [bob, state], // Alice's state used by Bob
    [bob, `${forged}.${sig}`], // payload rewritten to Bob, old signature
    [alice, `${payload}.${'A'.repeat(43)}`],
    [alice, 'not-a-state'],
    [alice, `${payload}`],
  ];
  for (const [u, s] of cases) {
    const res = await link(app, u, { code: CODE, state: s });
    assert.equal(res.statusCode, 400, s.slice(0, 20));
    assert.equal(res.json().error.message, 'state: invalid or expired');
  }
  t += STATE_TTL_MS + 1;
  assert.equal((await link(app, alice, { code: CODE, state })).statusCode, 400, 'expired');
  assert.equal(gh.calls.length, 0, 'GitHub never called');

  for (const body of [{ code: CODE }, { code: 'a b', state }, { code: CODE, state, extra: 1 }]) {
    assert.equal((await link(app, alice, body)).statusCode, 400);
  }
});

test('GitHub refusing the code is 400; upstream failures are a fixed 502 without upstream text', async () => {
  const alice = await seedUser(db, users);
  const refused = setup(fakeGitHub({ ghUserId: 1, installations: [], tokenResponse: { error: 'bad_verification_code', error_description: 'expired' } }));
  const s1 = (await startLink(refused.app, alice)).state;
  const r1 = await link(refused.app, alice, { code: CODE, state: s1 });
  assert.equal(r1.statusCode, 400);
  assert.equal(r1.json().error.message, 'code: invalid or expired');

  const failing = setup(fakeGitHub({ ghUserId: 1, installations: [], userStatus: 500 }));
  const s2 = (await startLink(failing.app, alice)).state;
  const r2 = await link(failing.app, alice, { code: CODE, state: s2 });
  assert.equal(r2.statusCode, 502);
  assert.ok(!r2.body.includes(USER_TOKEN) && !failing.logs.join('').includes(USER_TOKEN));
});

test('an installation linked to another WAFGap user is not taken over', async () => {
  const alice = await seedUser(db, users);
  const mallory = await seedUser(db, users);
  const id = newId();
  await db.insertInto('github_installations').values({ user_id: alice.userId, installation_id: id, account_login: 'alice', account_type: 'User' }).execute();
  // Mallory somehow controls a GitHub account that GitHub lists for this installation id.
  const { app } = setup(fakeGitHub({ ghUserId: 42, installations: [{ id, account: { id: 42, login: 'mallory', type: 'User' } }] }));
  const { state } = await startLink(app, mallory);
  const body = LinkInstallationsResponseSchema.parse((await link(app, mallory, { code: CODE, state })).json());
  assert.deepEqual(body.skipped.map((s) => s.reason), ['linked_to_another_user']);
  const row = await db.selectFrom('github_installations').select(['user_id', 'account_login']).where('installation_id', '=', id).executeTakeFirstOrThrow();
  assert.deepEqual(row, { user_id: alice.userId, account_login: 'alice' });
});

test('installations paginate up to the cap', async () => {
  const alice = await seedUser(db, users);
  const installations: Inst[] = Array.from({ length: 250 }, () => ({ id: newId(), account: { id: 9, login: 'bob', type: 'User' as const } }));
  const gh = fakeGitHub({ ghUserId: 1, installations });
  const { app } = setup(gh);
  const { state } = await startLink(app, alice);
  const body = LinkInstallationsResponseSchema.parse((await link(app, alice, { code: CODE, state })).json());
  assert.equal(body.skipped.length, 250);
  assert.equal(body.truncated, false);
  assert.equal(gh.calls.filter((c) => c.url.startsWith('/user/installations')).length, 3);
});

test('SECURITY: an organization installation links only for an active admin of that exact org', async () => {
  const alice = await seedUser(db, users);
  const ids = { admin: newId(), member: newId(), pending: newId(), billing: newId(), notMember: newId(), sso: newId(), renamed: newId() };
  const org = (id: number, accountId: number, login: string): Inst => ({ id, account: { id: accountId, login, type: 'Organization' } });
  const gh = fakeGitHub({
    ghUserId: 501,
    installations: [
      org(ids.admin, 900, 'acme'),
      org(ids.member, 901, 'beta'),
      org(ids.pending, 902, 'gamma'),
      org(ids.billing, 903, 'delta'),
      org(ids.notMember, 904, 'epsilon'),
      org(ids.sso, 905, 'saml-co'),
      org(ids.renamed, 906, 'old-name'), // the login now belongs to another org (id 999)
    ],
    memberships: {
      acme: { state: 'active', role: 'admin', organization: { id: 900 } },
      beta: { state: 'active', role: 'member', organization: { id: 901 } },
      gamma: { state: 'pending', role: 'admin', organization: { id: 902 } },
      delta: { state: 'active', role: 'billing_manager', organization: { id: 903 } },
      // epsilon: 404 (not a member)
      'saml-co': 403,
      'old-name': { state: 'active', role: 'admin', organization: { id: 999 } },
    },
  });
  const { app, logs } = setup(gh);
  const { state } = await startLink(app, alice);
  const res = await link(app, alice, { code: CODE, state });
  assert.equal(res.statusCode, 200, res.body);
  const body = LinkInstallationsResponseSchema.parse(res.json());
  assert.deepEqual(body.linked.map((i) => [i.installationId, i.accountLogin, i.accountType]), [[ids.admin, 'acme', 'Organization']]);
  assert.deepEqual(
    body.skipped.map((s) => [s.installationId, s.reason]),
    [ids.member, ids.pending, ids.billing, ids.notMember, ids.sso, ids.renamed].map((id) => [id, 'not_org_admin']),
  );
  // Every membership check used the user token, once per org.
  const checks = gh.calls.filter((c) => c.url.startsWith('/user/memberships/orgs/'));
  assert.equal(checks.length, 7);
  for (const c of checks) assert.equal(c.auth, `Bearer ${USER_TOKEN}`);
  const row = await db.selectFrom('github_installations').select(['user_id', 'account_type']).where('installation_id', '=', ids.admin).executeTakeFirstOrThrow();
  assert.deepEqual(row, { user_id: alice.userId, account_type: 'Organization' });
  const everything = res.body + logs.join('\n');
  assert.ok(!everything.includes(USER_TOKEN), 'user token leaked');
});

test('organization installations: a second admin can\'t take over; at most MAX_ORG_CHECKS checks; GitHub errors are a fixed 502', async () => {
  const alice = await seedUser(db, users);
  const bob = await seedUser(db, users);
  const id = newId();
  const acme = { ghUserId: 0, installations: [{ id, account: { id: 900, login: 'acme', type: 'Organization' as const } }], memberships: { acme: { state: 'active', role: 'admin', organization: { id: 900 } } } };
  const a = setup(fakeGitHub({ ...acme, ghUserId: 501 }));
  assert.equal(LinkInstallationsResponseSchema.parse((await link(a.app, alice, { code: CODE, state: (await startLink(a.app, alice)).state })).json()).linked.length, 1);
  const b = setup(fakeGitHub({ ...acme, ghUserId: 502 }));
  const bBody = LinkInstallationsResponseSchema.parse((await link(b.app, bob, { code: CODE, state: (await startLink(b.app, bob)).state })).json());
  assert.deepEqual(bBody.skipped.map((s) => s.reason), ['linked_to_another_user']);
  assert.equal((await db.selectFrom('github_installations').select('user_id').where('installation_id', '=', id).executeTakeFirstOrThrow()).user_id, alice.userId);

  const many: Inst[] = Array.from({ length: MAX_ORG_CHECKS + 5 }, (_, n) => ({ id: newId(), account: { id: 2000 + n, login: `org${n}`, type: 'Organization' as const } }));
  const capped = fakeGitHub({ ghUserId: 501, installations: many });
  const c = setup(capped);
  const cBody = LinkInstallationsResponseSchema.parse((await link(c.app, alice, { code: CODE, state: (await startLink(c.app, alice)).state })).json());
  assert.equal(capped.calls.filter((x) => x.url.startsWith('/user/memberships/orgs/')).length, MAX_ORG_CHECKS);
  assert.equal(cBody.skipped.length, MAX_ORG_CHECKS + 5);
  assert.equal(cBody.truncated, true);

  const failing = setup(fakeGitHub({ ...acme, ghUserId: 501, memberships: { acme: 500 } }));
  const r = await link(failing.app, alice, { code: CODE, state: (await startLink(failing.app, alice)).state });
  assert.equal(r.statusCode, 502);
  assert.ok(!r.body.includes(USER_TOKEN) && !failing.logs.join('').includes(USER_TOKEN));
});

test('SECURITY: repo listing is scoped to the user\'s installations; token is metadata-only', async () => {
  const alice = await seedUser(db, users);
  const bob = await seedUser(db, users);
  const id = newId();
  const susp = newId();
  await db.insertInto('github_installations').values([
    { user_id: alice.userId, installation_id: id, account_login: 'alice', account_type: 'User' },
    { user_id: alice.userId, installation_id: susp, account_login: 'alice', account_type: 'User', suspended_at: new Date() },
  ]).execute();
  const gh = fakeGitHub({ ghUserId: 1, installations: [] });
  const { app } = setup(gh);
  const ok = await app.inject({ method: 'GET', url: `/github/installations/${id}/repositories`, headers: alice.headers });
  assert.equal(ok.statusCode, 200, ok.body);
  assert.deepEqual(InstallationRepositoryListSchema.parse(ok.json()).items.map((r) => r.fullName), ['alice/shop', 'alice/blog']);
  assert.ok(!ok.body.includes(INST_TOKEN));
  const tokenReq = gh.calls.find((c) => c.url.endsWith('/access_tokens'))!;
  assert.deepEqual(JSON.parse(tokenReq.body!), { permissions: { metadata: 'read' } });

  const before = gh.calls.length;
  for (const url of [`/github/installations/${id}/repositories`, '/github/installations/12/repositories', '/github/installations/abc/repositories']) {
    const r = await app.inject({ method: 'GET', url, headers: bob.headers });
    assert.ok(r.statusCode === 404 || r.statusCode === 400, `${url}: ${r.statusCode}`);
  }
  assert.equal((await app.inject({ method: 'GET', url: `/github/installations/${id}/repositories`, headers: bob.headers })).statusCode, 404);
  assert.deepEqual(GitHubInstallationListSchema.parse((await app.inject({ method: 'GET', url: '/github/installations', headers: bob.headers })).json()).items, []);
  assert.equal((await app.inject({ method: 'GET', url: `/github/installations/${susp}/repositories`, headers: alice.headers })).statusCode, 400);
  assert.equal(gh.calls.length, before, 'no GitHub call for refused requests');
});

test('config: linking variables are all-or-none, and required in production', () => {
  const base = {
    DATABASE_URL: 'postgresql://postgres:postgres@127.0.0.1:54322/postgres',
    CLERK_JWT_KEY: '-----BEGIN PUBLIC KEY-----x-----END PUBLIC KEY-----',
    CLERK_ISSUER: 'https://x.example',
    CLERK_AUTHORIZED_PARTIES: 'http://localhost:3000',
  };
  const all = {
    GITHUB_APP_CLIENT_ID: 'Iv23liTEST',
    GITHUB_APP_PRIVATE_KEY: PEM,
    GITHUB_APP_CLIENT_SECRET: CLIENT_SECRET,
    GITHUB_STATE_SECRET: 'x'.repeat(44),
    GITHUB_OAUTH_REDIRECT_URL: REDIRECT,
  };
  assert.ok(loadApiConfig(base));
  assert.ok(loadApiConfig({ ...base, ...all }).GITHUB_APP_CLIENT_SECRET);
  assert.throws(() => loadApiConfig({ ...base, GITHUB_APP_CLIENT_ID: 'Iv23liTEST' }), /GITHUB_STATE_SECRET: set all/);
  assert.throws(() => loadApiConfig({ ...base, ...all, GITHUB_OAUTH_REDIRECT_URL: 'javascript:alert(1)' }), /GITHUB_OAUTH_REDIRECT_URL/);
  assert.throws(
    () => loadApiConfig({ ...base, ...all, GITHUB_STATE_SECRET: 'short' }),
    (e: Error) => e.message.includes('GITHUB_STATE_SECRET') && !e.message.includes(CLIENT_SECRET),
  );
  assert.throws(() => loadApiConfig({ ...base, NODE_ENV: 'production', GITHUB_APP_WEBHOOK_SECRET: 'w'.repeat(32) }), /GITHUB_APP_CLIENT_SECRET: required in production/);
});
