import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes, randomInt } from 'node:crypto';
import { sql } from 'kysely';
import { ProjectSchema, ScanSchema } from '@wafgap/shared';
import { CloudflareApiError, type CloudflareClient } from '@wafgap/cloudflare';
import { loggerOptions } from '../src/api/app.js';
import { DevTokenCipher } from '../src/crypto/index.js';
import { createDb } from '../src/db/client.js';
import { getProjectCredential } from '../src/db/projects.js';
import { MAX_PROJECTS } from '../src/billing/entitlement.js';
import { createGitHubClient } from '../src/github/client.js';
import { createGitHubOAuth } from '../src/github/oauth.js';
import { pollProject } from '../src/jobs/pollProject.js';
import type { Job } from '../src/jobs/queue.js';
import { seedProject, seedUser, testApp, type SeededUser } from './helpers/api.js';

/** Needs the local Supabase DB (`pnpm db:start`). */
const { db, destroy } = createDb('postgresql://postgres:postgres@127.0.0.1:54322/postgres');
const users: string[] = [];
after(async () => {
  if (users.length) await db.deleteFrom('users').where('id', 'in', users).execute();
  await destroy();
});

const PEM = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();
const CF_TOKEN = 'cfut_SECRETCLOUDFLARETOKEN_0123456789abcdef';
const ZONE = 'a'.repeat(32);
const cipher = new DevTokenCipher(randomBytes(32).toString('base64'), { nodeEnv: 'test' });

/** GitHub: the installation can see acme/shop (default branch trunk) and nothing else. */
const ghFetch = (async (input: string | URL, init?: RequestInit) => {
  const u = new URL(String(input));
  if (u.pathname.endsWith('/access_tokens')) {
    const body = JSON.parse(String(init?.body));
    if (body.repositories?.[0] !== 'shop') return new Response('{"message":"no"}', { status: 422 });
    return Response.json({ token: 'ghs_x'.padEnd(40, 'x'), expires_at: new Date(Date.now() + 3600_000).toISOString() }, { status: 201 });
  }
  if (u.pathname === '/repos/acme/shop') return Response.json({ full_name: 'acme/shop', default_branch: 'trunk', private: true });
  return new Response('{}', { status: 404 });
}) as typeof fetch;

type CfBehaviour = 'ok' | 'rejected' | 'no_zone' | 'graphql' | 'disabled' | 'down';
function fakeCf(token: string, seen: string[]): CloudflareClient {
  seen.push(token);
  const behaviour = (/_(rejected|no_zone|graphql|disabled|down)$/.exec(token)?.[1] ?? 'ok') as CfBehaviour;
  return {
    async fetchZoneSettings() {
      switch (behaviour) {
        case 'rejected': throw new CloudflareApiError('http', `Cloudflare HTTP 403: ${token}`, 403);
        case 'no_zone': throw new CloudflareApiError('zone', 'Zone not found', undefined, 'zone_not_found');
        case 'graphql': throw new CloudflareApiError('graphql', `not authorized ${token}`);
        case 'disabled': throw new CloudflareApiError('zone', 'disabled', undefined, 'analytics_disabled');
        case 'down': throw new CloudflareApiError('http', 'Cloudflare HTTP 503', 503);
        default: return { enabled: true, maxDuration: 86400, maxNumberOfFields: 30, maxPageSize: 10000, notOlderThan: 2592000 };
      }
    },
  } as unknown as CloudflareClient;
}

function setup(opts: { enqueueFails?: boolean } = {}) {
  const logs: string[] = [];
  const jobs: Job[] = [];
  const cfTokens: string[] = [];
  const retry = { sleep: async () => {}, maxAttempts: 2 };
  const app = testApp(db, {
    github: {
      client: createGitHubClient({ appId: 'Iv23liTEST', privateKey: PEM, fetch: ghFetch, retry }),
      oauth: createGitHubOAuth({ clientId: 'Iv23liTEST', clientSecret: 'x'.repeat(30), redirectUrl: 'http://localhost:3000/cb', stateSecret: 's'.repeat(40), fetch: ghFetch }),
    },
    writes: { cipher, createCfClient: (t) => fakeCf(t, cfTokens), queue: { enqueue: async (j) => {
      if (opts.enqueueFails) throw new Error('sqs down');
      jobs.push(j);
    } } },
    logger: loggerOptions('info', { write: (m: string) => void logs.push(m) }),
  });
  return { app, logs, jobs, cfTokens };
}

async function userWithInstallation(): Promise<SeededUser & { installationId: number }> {
  const u = await seedUser(db, users);
  const installationId = randomInt(1_000_000, 2 ** 47);
  await db.insertInto('github_installations').values({ user_id: u.userId, installation_id: installationId, account_login: 'acme', account_type: 'User' }).execute();
  return { ...u, installationId };
}

const body = (installationId: number, over: Record<string, unknown> = {}, cf: Record<string, unknown> = {}) => ({
  name: 'Shop',
  githubInstallationId: installationId,
  githubRepo: 'acme/shop',
  hostnames: ['Shop.Example.com'],
  provider: 'cloudflare',
  cloudflare: { zoneId: ZONE, apiToken: CF_TOKEN, ...cf },
  ...over,
});
const create = (app: ReturnType<typeof setup>['app'], u: SeededUser, payload: unknown) =>
  app.inject({ method: 'POST', url: '/projects', headers: u.headers, payload: payload as object });
const projectCount = async (userId: string) =>
  Number((await db.selectFrom('projects').select((eb) => eb.fn.countAll<string>().as('n')).where('user_id', '=', userId).executeTakeFirstOrThrow()).n);

test('POST /projects: checks, encrypts the token bound to the project, never returns or logs it', async () => {
  const alice = await userWithInstallation();
  const { app, logs, cfTokens } = setup();
  const res = await create(app, alice, body(alice.installationId));
  assert.equal(res.statusCode, 201, res.body);
  const p = ProjectSchema.parse(res.json());
  assert.deepEqual([p.githubRepo, p.githubDefaultBranch, p.hostnames, p.cloudflare.zoneId], ['acme/shop', 'trunk', ['shop.example.com'], ZONE]);
  assert.deepEqual(cfTokens, [CF_TOKEN], 'the token went to Cloudflare once');

  const stored = (await getProjectCredential(db, p.id))!;
  assert.ok(!stored.ciphertext.toString('latin1').includes(CF_TOKEN));
  assert.equal(await cipher.decrypt(stored, { projectId: p.id, purpose: 'waf-credential' }), CF_TOKEN);
  await assert.rejects(cipher.decrypt(stored, { projectId: '00000000-0000-4000-8000-000000000000', purpose: 'waf-credential' }), 'bound to its project');
  assert.ok(!(res.body + logs.join('\n')).includes(CF_TOKEN));
  assert.ok(!res.body.includes('credential') && !res.body.includes('apiToken'));
});

test('POST /projects: queues the first scan (ids only) in the new project', async () => {
  const alice = await userWithInstallation();
  const { app, jobs } = setup();
  const p = ProjectSchema.parse((await create(app, alice, body(alice.installationId))).json());
  const scans = await db.selectFrom('scans').select(['id', 'status', 'trigger']).where('project_id', '=', p.id).execute();
  assert.deepEqual(scans.map((s) => [s.status, s.trigger]), [['queued', 'manual']]);
  assert.deepEqual(jobs, [{ type: 'poll_project', projectId: p.id, scanId: scans[0]!.id }]);

  // A duplicate is refused and queues nothing more.
  assert.equal((await create(app, alice, body(alice.installationId))).statusCode, 409);
  assert.equal(jobs.length, 1);
});

test('POST /projects: still 201 when the first scan cannot be queued (the tick polls it later)', async () => {
  const alice = await userWithInstallation();
  const { app, jobs, logs } = setup({ enqueueFails: true });
  const res = await create(app, alice, body(alice.installationId));
  assert.equal(res.statusCode, 201, res.body);
  assert.equal(jobs.length, 0);
  assert.equal(await projectCount(alice.userId), 1);
  assert.match(logs.join('\n'), /first scan not queued/);
});

test('POST /projects: each failed check is its own 4xx and writes nothing', async () => {
  const alice = await userWithInstallation();
  const bob = await userWithInstallation();
  const susp = randomInt(1_000_000, 2 ** 47);
  await db.insertInto('github_installations').values({ user_id: alice.userId, installation_id: susp, account_login: 'acme', account_type: 'User', suspended_at: new Date() }).execute();
  const { app, logs, jobs } = setup();

  const cases: Array<[SeededUser, unknown, number, RegExp]> = [
    [bob, body(alice.installationId), 404, /Not found/], // SECURITY: Alice's installation
    [alice, body(999_999_999_999), 404, /Not found/],
    [alice, body(susp), 400, /suspended/],
    [alice, body(alice.installationId, { githubRepo: 'acme/secret' }), 400, /cannot access this repository/],
    [alice, body(alice.installationId, {}, { apiToken: `${CF_TOKEN}_rejected` }), 400, /rejected the token/],
    [alice, body(alice.installationId, {}, { apiToken: `${CF_TOKEN}_no_zone` }), 400, /cannot read this zone/],
    [alice, body(alice.installationId, {}, { apiToken: `${CF_TOKEN}_graphql` }), 400, /cannot read this zone/],
    [alice, body(alice.installationId, {}, { apiToken: `${CF_TOKEN}_disabled` }), 400, /plan does not include/],
    [alice, body(alice.installationId, {}, { apiToken: `${CF_TOKEN}_down` }), 502, /upstream service failed/],
    [alice, body(alice.installationId, { provider: 'akamai' }), 400, /./],
    [alice, body(alice.installationId, { extra: 1 }), 400, /./],
    [alice, body(alice.installationId, {}, { extra: 1 }), 400, /./],
    [alice, body(alice.installationId, { hostnames: ['https://shop.example.com'] }), 400, /hostname/],
    [alice, body(alice.installationId, { hostnames: ['*.example.com'] }), 400, /hostname/],
    [alice, body(alice.installationId, { hostnames: ['shop.example.com:8080'] }), 400, /hostname/],
    [alice, body(alice.installationId, { hostnames: ['a.example.com', 'A.example.com'] }), 400, /repeat/],
    [alice, body(alice.installationId, { hostnames: [] }), 400, /./],
    [alice, body(alice.installationId, { githubRepo: '../x' }), 400, /owner\/name/],
    [alice, body(alice.installationId, {}, { zoneId: 'zone' }), 400, /zone ID/],
    [alice, body(alice.installationId, {}, { apiToken: 'has space in it 0123456789' }), 400, /token/],
  ];
  for (const [u, payload, status, msg] of cases) {
    const res = await create(app, u, payload);
    assert.equal(res.statusCode, status, `${JSON.stringify(payload).slice(0, 150)} → ${res.body}`);
    assert.match(res.json().error.message, msg);
    assert.ok(!res.body.includes(CF_TOKEN), 'token never echoed');
  }
  assert.equal(await projectCount(alice.userId), 0);
  assert.equal(await projectCount(bob.userId), 0);
  assert.equal(jobs.length, 0, 'no scan without a project');
  assert.ok(!logs.join('\n').includes(CF_TOKEN));
});

test('POST /projects: duplicate is 409; Free allows one project, even under concurrency', async () => {
  const alice = await userWithInstallation();
  const { app } = setup();
  assert.equal((await create(app, alice, body(alice.installationId))).statusCode, 201);
  const dup = await create(app, alice, body(alice.installationId, { name: 'again' }));
  assert.equal(dup.statusCode, 409);
  assert.equal(dup.json().error.code, 'conflict');

  const zones = Array.from({ length: 4 }, (_, i) => (i + 1).toString(16).padStart(32, 'c'));
  const results = await Promise.all(zones.map((z) => create(app, alice, body(alice.installationId, {}, { zoneId: z }))));
  assert.ok(results.every((r) => r.statusCode === 409 && /Free plan includes 1 project/.test(r.json().error.message)));
  assert.equal(await projectCount(alice.userId), MAX_PROJECTS.free);
});

test('POST /projects: Pro allows ten, and the limit holds under concurrency (user row locked)', async () => {
  const alice = await userWithInstallation();
  await db.updateTable('users').set({ pro_until: new Date(Date.now() + 86_400_000) }).where('id', '=', alice.userId).execute();
  const { app } = setup();
  const zones = Array.from({ length: MAX_PROJECTS.pro + 3 }, (_, i) => (i + 1).toString(16).padStart(32, 'b'));
  const results = await Promise.all(zones.map((z) => create(app, alice, body(alice.installationId, {}, { zoneId: z }))));
  assert.equal(results.filter((r) => r.statusCode === 201).length, MAX_PROJECTS.pro);
  assert.ok(results.filter((r) => r.statusCode !== 201).every((r) => r.statusCode === 409 && /limit reached \(10\)/.test(r.json().error.message)));
  assert.equal(await projectCount(alice.userId), MAX_PROJECTS.pro);
});

test('POST /projects: an expired Pro (pro_until in the past) is Free again', async () => {
  const alice = await userWithInstallation();
  await db.updateTable('users').set({ pro_until: new Date(Date.now() - 1000) }).where('id', '=', alice.userId).execute();
  const { app } = setup();
  assert.equal((await create(app, alice, body(alice.installationId))).statusCode, 201);
  const second = await create(app, alice, body(alice.installationId, {}, { zoneId: 'd'.repeat(32) }));
  assert.equal(second.statusCode, 409);
});

test('POST /projects/:id/scans: a project beyond the Free allowance is paused (409, nothing queued)', async () => {
  const alice = await seedUser(db, users);
  const kept = await seedProject(db, alice.userId);
  const paused = await seedProject(db, alice.userId);
  const { app, jobs } = setup();
  const res = await app.inject({ method: 'POST', url: `/projects/${paused}/scans`, headers: alice.headers });
  assert.equal(res.statusCode, 409);
  assert.match(res.json().error.message, /paused/);
  assert.equal(jobs.length, 0);
  assert.equal((await app.inject({ method: 'POST', url: `/projects/${kept}/scans`, headers: alice.headers })).statusCode, 202);
  await db.updateTable('users').set({ pro_until: new Date(Date.now() + 86_400_000) }).where('id', '=', alice.userId).execute();
  assert.equal((await app.inject({ method: 'POST', url: `/projects/${paused}/scans`, headers: alice.headers })).statusCode, 202, 'Pro resumes it');
});

test('POST /projects/:id/scans: queues ids only; another user gets 404; one at a time; 10-minute limit', async () => {
  const alice = await seedUser(db, users);
  const bob = await seedUser(db, users);
  const pid = await seedProject(db, alice.userId);
  const { app, jobs } = setup();
  const post = (u: SeededUser) => app.inject({ method: 'POST', url: `/projects/${pid}/scans`, headers: u.headers });

  const denied = await post(bob);
  assert.equal(denied.statusCode, 404, 'SECURITY: Bob cannot scan Alice\'s project');
  assert.equal(jobs.length, 0);
  assert.equal((await db.selectFrom('scans').select('id').where('project_id', '=', pid).execute()).length, 0);

  const results = await Promise.all(Array.from({ length: 10 }, () => post(alice)));
  const ok = results.filter((r) => r.statusCode === 202);
  assert.equal(ok.length, 1, 'exactly one of 10 concurrent requests');
  const scan = ScanSchema.parse(ok[0]!.json());
  assert.deepEqual([scan.status, scan.trigger], ['queued', 'manual']);
  assert.deepEqual(jobs, [{ type: 'poll_project', projectId: pid, scanId: scan.id }]);
  for (const r of results.filter((x) => x.statusCode !== 202)) {
    assert.equal(r.statusCode, 429);
    assert.equal(r.json().error.code, 'rate_limited');
    assert.ok(Number(r.headers['retry-after']) >= 1);
  }

  await db.updateTable('scans').set({ status: 'succeeded', finished_at: new Date() }).where('id', '=', scan.id).execute();
  const tooSoon = await post(alice);
  assert.equal(tooSoon.statusCode, 429);
  const wait = Number(tooSoon.headers['retry-after']);
  assert.ok(wait > 500 && wait <= 600, `retry-after ${wait}`);

  await sql`update scans set created_at = now() - interval '11 minutes' where id = ${scan.id}`.execute(db);
  assert.equal((await post(alice)).statusCode, 202, 'allowed after 10 minutes');

  // A queued/running scan stuck for over 15 minutes (a crashed job) stops blocking.
  await sql`update scans set created_at = now() - interval '16 minutes' where project_id = ${pid}`.execute(db);
  assert.equal((await post(alice)).statusCode, 202);
});

test('pollProject with a scanId claims it once; a replay is a no-op', async () => {
  const alice = await seedUser(db, users);
  const pid = await seedProject(db, alice.userId);
  const scan = await db.insertInto('scans').values({ project_id: pid, trigger: 'manual', status: 'succeeded' }).returning('id').executeTakeFirstOrThrow();
  const res = await pollProject(pid, {
    db,
    now: () => new Date(),
    createCfClient: () => assert.fail('must not run'),
    getCfToken: async () => assert.fail('must not decrypt'),
    getRoutes: async () => [],
    maxFindings: 100,
  }, { scanId: scan.id });
  assert.equal(res.skipped, true);
  const row = await db.selectFrom('scans').select('status').where('id', '=', scan.id).executeTakeFirstOrThrow();
  assert.equal(row.status, 'succeeded');
});

test('POST /cloudflare/check: same verdicts as create, stores nothing, rate-limited per user, token never echoed', async () => {
  const alice = await seedUser(db, users);
  const bob = await seedUser(db, users);
  const { app, logs, cfTokens } = setup();
  const check = (u: SeededUser, payload: unknown) => app.inject({ method: 'POST', url: '/cloudflare/check', headers: u.headers, payload: payload as object });

  const ok = await check(alice, { zoneId: ZONE, apiToken: CF_TOKEN });
  assert.equal(ok.statusCode, 200, ok.body);
  assert.deepEqual(ok.json(), { ok: true });
  const rejected = await check(alice, { zoneId: ZONE, apiToken: `${CF_TOKEN}_rejected` });
  assert.equal(rejected.statusCode, 400);
  assert.match(rejected.json().error.message, /rejected the token/);
  assert.equal((await check(alice, { zoneId: ZONE, apiToken: `${CF_TOKEN}_disabled` })).json().error.message, "cloudflare.zoneId: this zone's plan does not include firewall event analytics");
  assert.equal((await check(alice, { zoneId: ZONE, apiToken: CF_TOKEN, extra: 1 })).statusCode, 400);
  assert.equal((await check(alice, { zoneId: 'nope', apiToken: CF_TOKEN })).statusCode, 400);
  assert.equal(cfTokens.length, 3, 'invalid bodies never reach Cloudflare');

  // 10 per minute per user: 3 counted above (invalid bodies are rejected before the limiter)
  const more = await Promise.all(Array.from({ length: 9 }, () => check(alice, { zoneId: ZONE, apiToken: CF_TOKEN })));
  assert.deepEqual(more.map((r) => r.statusCode).sort(), [...Array(7).fill(200), 429, 429]);
  const limited = more.find((r) => r.statusCode === 429)!;
  assert.equal(limited.json().error.code, 'rate_limited');
  assert.ok(Number(limited.headers['retry-after']) >= 1);
  assert.equal((await check(bob, { zoneId: ZONE, apiToken: CF_TOKEN })).statusCode, 200, 'per user');
  assert.equal(await projectCount(alice.userId), 0, 'stores nothing');
  assert.ok(!(logs.join('\n') + rejected.body).includes(CF_TOKEN));
  assert.equal((await app.inject({ method: 'POST', url: '/cloudflare/check', payload: { zoneId: ZONE, apiToken: CF_TOKEN } })).statusCode, 401);
});
