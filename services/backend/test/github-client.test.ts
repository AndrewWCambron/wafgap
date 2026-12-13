import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, verify } from 'node:crypto';
import { createAppJwt, createGitHubClient, GitHubApiError, MAX_TREE_FILES } from '../src/github/client.js';
import { isBranchName, isRepoFullName, isSafeRepoPath } from '../src/github/paths.js';
import { loadGitHubAppConfig } from '../src/config.js';

const keys = generateKeyPairSync('rsa', { modulusLength: 2048 });
const PEM = keys.privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();
const SHA = 'a'.repeat(40);
const NOW = Date.UTC(2026, 11, 13, 12, 0, 0);
const TOKEN = 'ghs_SECRETINSTALLATIONTOKEN0123456789';

interface Call { url: string; method: string; headers: Record<string, string>; body?: unknown }

/** Fake GitHub: routes by method + path; records every call. */
function fakeGitHub(routes: Record<string, (c: Call) => Response>) {
  const calls: Call[] = [];
  const fetchFn = (async (url: string | URL, init?: RequestInit) => {
    const u = new URL(String(url));
    const c: Call = {
      url: u.pathname + u.search,
      method: init?.method ?? 'GET',
      headers: init?.headers as Record<string, string>,
      ...(init?.body ? { body: JSON.parse(String(init.body)) } : {}),
    };
    calls.push(c);
    const key = `${c.method} ${u.pathname}`;
    const handler = routes[key] ?? Object.entries(routes).find(([k]) => k.endsWith('*') && key.startsWith(k.slice(0, -1)))?.[1];
    return handler ? handler(c) : new Response('{"message":"Not Found"}', { status: 404 });
  }) as typeof fetch;
  return { calls, fetchFn };
}

const tokenRoute = (expiresInMs = 3600_000) => () =>
  Response.json({ token: TOKEN, expires_at: new Date(NOW + expiresInMs).toISOString() }, { status: 201 });

function client(fetchFn: typeof fetch, now = () => NOW) {
  return createGitHubClient({ appId: 'Iv23liTESTCLIENT', privateKey: PEM, fetch: fetchFn, now, retry: { sleep: async () => {}, maxAttempts: 2 } });
}

test('app JWT: RS256, iss = client ID, iat 60 s back, exp under 10 min, verifies with the public key', () => {
  const jwt = createAppJwt('Iv23liTESTCLIENT', keys.privateKey, NOW);
  const [h, p, s] = jwt.split('.');
  assert.deepEqual(JSON.parse(Buffer.from(h!, 'base64url').toString()), { alg: 'RS256', typ: 'JWT' });
  const claims = JSON.parse(Buffer.from(p!, 'base64url').toString());
  assert.deepEqual(claims, { iss: 'Iv23liTESTCLIENT', iat: NOW / 1000 - 60, exp: NOW / 1000 + 540 });
  assert.ok(verify('sha256', Buffer.from(`${h}.${p}`), keys.publicKey, Buffer.from(s!, 'base64url')));
});

test('installation tokens are scoped to one repo and the needed permission, and cached', async () => {
  let t = NOW;
  const { calls, fetchFn } = fakeGitHub({
    'POST /app/installations/42/access_tokens': tokenRoute(),
    'GET /repos/acme/shop/git/ref/heads/main': () => Response.json({ object: { sha: SHA, type: 'commit' } }),
  });
  const gh = client(fetchFn, () => t);
  assert.equal(await gh.getHeadSha(42, 'acme/shop', 'main'), SHA);
  assert.equal(await gh.getHeadSha(42, 'acme/shop', 'main'), SHA);
  const tokenCalls = calls.filter((c) => c.url.includes('access_tokens'));
  assert.equal(tokenCalls.length, 1, 'second call reuses the token');
  assert.deepEqual(tokenCalls[0]!.body, { repositories: ['shop'], permissions: { contents: 'read' } });
  assert.match(tokenCalls[0]!.headers.authorization!, /^Bearer ey/);
  const repoCall = calls.find((c) => c.url.startsWith('/repos/'))!;
  assert.equal(repoCall.headers.authorization, `Bearer ${TOKEN}`);
  assert.equal(repoCall.headers['x-github-api-version'], '2026-03-10');

  t = NOW + 56 * 60_000; // within 5 min of expiry
  await gh.getHeadSha(42, 'acme/shop', 'main');
  assert.equal(calls.filter((c) => c.url.includes('access_tokens')).length, 2, 'renewed near expiry');
  await gh.installationToken(42, 'acme/other', { contents: 'read' });
  assert.equal(calls.filter((c) => c.url.includes('access_tokens')).length, 3, 'another repo, another token');
});

test('SECURITY: tokens and upstream text never appear in errors', async () => {
  const { fetchFn } = fakeGitHub({
    'POST /app/installations/42/access_tokens': tokenRoute(),
    'GET /repos/acme/shop/git/trees/*': () => new Response(`{"message":"boom ${TOKEN}"}`, { status: 500 }),
    'GET /repos/acme/shop/contents/*': () => new Response('<html>' + TOKEN, { status: 200 }),
  });
  const gh = client(fetchFn);
  for (const p of [gh.getTree(42, 'acme/shop', SHA)]) {
    const err = await p.then(() => null, (e: unknown) => e);
    assert.ok(err instanceof GitHubApiError);
    assert.equal(err.status, 500);
    assert.ok(!String(err.message).includes(TOKEN) && !String(err.stack).includes(TOKEN));
    assert.ok(!JSON.stringify(err).includes(TOKEN));
  }
  const denied = fakeGitHub({ 'POST /app/installations/42/access_tokens': () => new Response(`{"message":"${TOKEN}"}`, { status: 422 }) });
  const err = await client(denied.fetchFn).getHeadSha(42, 'acme/shop', 'main').catch((e: unknown) => e);
  assert.ok(err instanceof GitHubApiError && err.status === 422 && !err.message.includes(TOKEN));
});

test('SECURITY: unsafe repo names, paths, SHAs and branches are refused before any request', async () => {
  const { calls, fetchFn } = fakeGitHub({ 'POST /app/installations/42/access_tokens': tokenRoute() });
  const gh = client(fetchFn);
  const bad: Array<() => Promise<unknown>> = [
    () => gh.getFileAtRef(42, 'acme/shop', '../../etc/passwd', SHA),
    () => gh.getFileAtRef(42, 'acme/shop', '/abs', SHA),
    () => gh.getFileAtRef(42, 'acme/shop', 'a//b', SHA),
    () => gh.getFileAtRef(42, 'acme/shop', 'a\\b', SHA),
    () => gh.getFileAtRef(42, 'acme/shop', 'a\u0000b', SHA),
    () => gh.getFileAtRef(42, 'acme/shop', 'x'.repeat(1025), SHA),
    () => gh.getFileAtRef(42, 'acme/shop', 'ok.js', 'main'),
    () => gh.getFileAtRef(42, 'acme/shop', 'ok.js', `${SHA}/../x`),
    () => gh.getTree(42, '../shop', SHA),
    () => gh.getTree(42, 'acme/..', SHA),
    () => gh.getTree(42, 'acme/shop/extra', SHA),
    () => gh.getHeadSha(42, 'acme/shop', '../main'),
    () => gh.getHeadSha(42, 'acme/shop', 'main?x=1'),
    () => gh.getHeadSha(0, 'acme/shop', 'main'),
    () => gh.getInstallation(-1),
  ];
  for (const f of bad) {
    const err = await f().then(() => null, (e: unknown) => e);
    assert.ok(err instanceof GitHubApiError && err.kind === 'invalid_input', String(f));
  }
  assert.equal(calls.length, 0);
  assert.ok(isSafeRepoPath('src/routes/users.js') && isSafeRepoPath('.github/x.yml') && isSafeRepoPath('a/b c/ü.js'));
  assert.ok(isBranchName('feature/x-1') && !isBranchName('a..b') && !isBranchName('x.lock'));
  assert.ok(isRepoFullName('a.b/c_d-e') && !isRepoFullName('a/b/c'));
});

test('getFileAtRef: raw text, path encoding, 404 → null, size and binary limits', async () => {
  const { calls, fetchFn } = fakeGitHub({
    'POST /app/installations/42/access_tokens': tokenRoute(),
    'GET /repos/acme/shop/contents/src/a%20b%23.js': () => new Response('const x = 1;\n'),
    'GET /repos/acme/shop/contents/big.js': () => new Response(new ReadableStream({
      start(c) { for (let i = 0; i < 20; i++) c.enqueue(new Uint8Array(64 * 1024)); c.close(); },
    })),
    'GET /repos/acme/shop/contents/declared.js': () => new Response('x', { headers: { 'content-length': String(10 * 1024 * 1024) } }),
    'GET /repos/acme/shop/contents/img.png': () => new Response(new Uint8Array([0x89, 0x50, 0xff, 0xfe, 0x00])),
  });
  const gh = client(fetchFn);
  assert.equal(await gh.getFileAtRef(42, 'acme/shop', 'src/a b#.js', SHA), 'const x = 1;\n');
  const call = calls.find((c) => c.url.includes('/contents/'))!;
  assert.equal(call.url, `/repos/acme/shop/contents/src/a%20b%23.js?ref=${SHA}`);
  assert.equal(call.headers.accept, 'application/vnd.github.raw+json');
  assert.equal(await gh.getFileAtRef(42, 'acme/shop', 'missing.js', SHA), null);
  for (const [path, kind] of [['big.js', 'too_large'], ['declared.js', 'too_large'], ['img.png', 'binary']] as const) {
    const err = await gh.getFileAtRef(42, 'acme/shop', path, SHA, 1024 * 1024).catch((e: unknown) => e);
    assert.ok(err instanceof GitHubApiError && err.kind === kind, path);
  }
});

test('getTree: blobs only, unsafe paths dropped, truncation passed on, schema checked', async () => {
  const tree = [
    { path: 'src', type: 'tree' },
    { path: 'src/app.js', type: 'blob', size: 10 },
    { path: '../evil', type: 'blob', size: 1 },
    { path: 'a\\b', type: 'blob', size: 1 },
    { path: 'sub', type: 'commit' },
  ];
  const { fetchFn } = fakeGitHub({
    'POST /app/installations/42/access_tokens': tokenRoute(),
    [`GET /repos/acme/shop/git/trees/${SHA}`]: () => Response.json({ sha: SHA, truncated: true, tree }),
    [`GET /repos/acme/bad/git/trees/${SHA}`]: () => Response.json({ tree: 'nope' }),
    [`GET /repos/acme/huge/git/trees/${SHA}`]: () =>
      Response.json({ truncated: false, tree: Array.from({ length: MAX_TREE_FILES + 5 }, (_, i) => ({ path: `f${i}.js`, type: 'blob', size: 1 })) }),
  });
  const gh = client(fetchFn);
  assert.deepEqual(await gh.getTree(42, 'acme/shop', SHA), { files: [{ path: 'src/app.js', size: 10 }], truncated: true, skipped: 2 });
  const err = await gh.getTree(42, 'acme/bad', SHA).catch((e: unknown) => e);
  assert.ok(err instanceof GitHubApiError && err.kind === 'schema');
  const huge = await gh.getTree(42, 'acme/huge', SHA);
  assert.equal(huge.files.length, MAX_TREE_FILES);
  assert.equal(huge.truncated, true);
});

test('getInstallation: account and suspension; 404 → null; retries 5xx', async () => {
  let n = 0;
  const { fetchFn } = fakeGitHub({
    'GET /app/installations/7': () =>
      ++n === 1 ? new Response('', { status: 502 }) : Response.json({ id: 7, account: { login: 'acme', type: 'Organization' }, suspended_at: '2026-12-01T00:00:00Z' }),
  });
  const gh = client(fetchFn);
  assert.deepEqual(await gh.getInstallation(7), { id: 7, accountLogin: 'acme', accountType: 'Organization', suspendedAt: new Date('2026-12-01T00:00:00Z') });
  assert.equal(n, 2);
  assert.equal(await gh.getInstallation(8), null);
});

test('config: GitHub App variables are validated without echoing values', () => {
  const base = { DATABASE_URL: 'postgresql://postgres:postgres@127.0.0.1:54322/postgres' };
  const ok = loadGitHubAppConfig({ ...base, GITHUB_APP_CLIENT_ID: 'Iv23liABCDEF', GITHUB_APP_PRIVATE_KEY: PEM.replace(/\n/g, '\\n'), GITHUB_APP_SLUG: 'wafgap-dev' });
  assert.ok(ok.GITHUB_APP_PRIVATE_KEY.startsWith('-----BEGIN RSA PRIVATE KEY-----\n'));
  const secret = 'NOT-A-KEY-but-secret-looking-value';
  assert.throws(
    () => loadGitHubAppConfig({ ...base, GITHUB_APP_CLIENT_ID: 'Iv23liABCDEF', GITHUB_APP_PRIVATE_KEY: secret, GITHUB_APP_SLUG: 'wafgap-dev' }),
    (e: Error) => e.message.includes('GITHUB_APP_PRIVATE_KEY') && !e.message.includes(secret),
  );
  const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  assert.throws(() => loadGitHubAppConfig({ ...base, GITHUB_APP_CLIENT_ID: 'Iv23liABCDEF', GITHUB_APP_PRIVATE_KEY: ec, GITHUB_APP_SLUG: 'wafgap-dev' }));
});
