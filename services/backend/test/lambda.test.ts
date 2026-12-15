import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac, randomInt } from 'node:crypto';
import { ConfigError, loadApiConfig, loadWorkerConfig } from '../src/config.js';
import { withSecrets } from '../src/aws/secrets.js';
import { sqsJobQueue } from '../src/jobs/sqsQueue.js';
import { lambdaHandler } from '../src/api/lambdaHandler.js';
import { createDb } from '../src/db/client.js';
import { seedProject, seedUser, sessionToken, testApp } from './helpers/api.js';

const { db, destroy } = createDb('postgresql://postgres:postgres@127.0.0.1:54322/postgres');
const users: string[] = [];
after(async () => {
  if (users.length) await db.deleteFrom('users').where('id', 'in', users).execute();
  await destroy();
});

const SECRET_VALUE = 'postgresql://u:SUPER-SECRET-PW@db.example.com:6543/postgres';

test('secrets: merged over the env from one JSON secret; unknown keys and bad JSON refused without echoing values', async () => {
  const src = (value: string | undefined) => ({ get: async () => value });
  const env = { APP_SECRET_ID: 'arn:aws:secretsmanager:us-east-1:1:secret:wafgap', NODE_ENV: 'production', DATABASE_URL: 'postgresql://old' };
  assert.deepEqual(await withSecrets({ NODE_ENV: 'test' }, src(undefined)), { NODE_ENV: 'test' }, 'no APP_SECRET_ID: env unchanged');
  const merged = await withSecrets(env, src(JSON.stringify({ DATABASE_URL: SECRET_VALUE, LLM_API_KEY: 'sk-ant-x' })));
  assert.equal(merged.DATABASE_URL, SECRET_VALUE);
  assert.equal(merged.LLM_API_KEY, 'sk-ant-x');

  for (const [raw, pattern] of [
    [JSON.stringify({ DATABASE_URL: SECRET_VALUE, CLERK_ISSUER: SECRET_VALUE }), /CLERK_ISSUER/],
    [`{"DATABASE_URL": "${SECRET_VALUE}"`, /not a JSON object/],
    [JSON.stringify({ DATABASE_URL: 42, LLM_API_KEY: SECRET_VALUE }), /DATABASE_URL/],
    [undefined, /no string value/],
  ] as const) {
    await assert.rejects(withSecrets(env, src(raw)), (err: Error) => {
      assert.ok(err instanceof ConfigError);
      assert.match(err.message, pattern);
      assert.ok(!err.message.includes('SUPER-SECRET'), err.message);
      return true;
    });
  }
});

test('production config: required variables named, values never echoed', () => {
  const base = { NODE_ENV: 'production', DATABASE_URL: SECRET_VALUE };
  assert.throws(() => loadWorkerConfig(base), (err: Error) => {
    for (const k of ['QUEUE_URL', 'KMS_KEY_ARN', 'GITHUB_APP_CLIENT_ID', 'GITHUB_APP_PRIVATE_KEY', 'LLM_API_KEY']) assert.match(err.message, new RegExp(k));
    assert.ok(!err.message.includes('SUPER-SECRET'));
    return true;
  });
  assert.throws(() => loadWorkerConfig({ ...base, QUEUE_URL: 'http://insecure/q' }), /QUEUE_URL: must be an https URL/);
  assert.throws(() => loadApiConfig({ ...base, CLERK_JWT_KEY: '-----BEGIN PUBLIC KEY-----\nx\n-----END PUBLIC KEY-----', CLERK_ISSUER: 'https://x.clerk.accounts.dev', CLERK_AUTHORIZED_PARTIES: 'https://app.wafgap.com', GITHUB_APP_WEBHOOK_SECRET: 'w'.repeat(32) }), /QUEUE_URL: required in production/);
});

test('SQS queue: sends the validated job as JSON; invalid jobs never reach SQS', async () => {
  const sent: Array<{ QueueUrl?: string; MessageBody?: string }> = [];
  const q = sqsJobQueue({ send: (async (cmd: { input: { QueueUrl?: string; MessageBody?: string } }) => sent.push(cmd.input)) as never }, 'https://sqs.us-east-1.amazonaws.com/1/wafgap-jobs');
  await q.enqueue({ type: 'tick' });
  assert.deepEqual(sent, [{ QueueUrl: 'https://sqs.us-east-1.amazonaws.com/1/wafgap-jobs', MessageBody: '{"type":"tick"}' }]);
  await assert.rejects(q.enqueue({ type: 'poll_project', projectId: 'nope' } as never));
  await assert.rejects(q.enqueue({ type: 'poll_project', projectId: '00000000-0000-4000-8000-000000000000', token: 'x' } as never), 'extra fields (e.g. a token) are refused');
  assert.equal(sent.length, 1);
});

const WEBHOOK_SECRET = 'lambda-webhook-secret-0123456789abcdef';

function httpApiEvent(method: string, rawPath: string, opts: { query?: string; headers?: Record<string, string>; body?: Buffer; base64?: boolean } = {}) {
  return {
    version: '2.0',
    routeKey: '$default',
    rawPath,
    rawQueryString: opts.query ?? '',
    // Real HTTP API events carry both forms; API Gateway joins repeated keys with commas here.
    ...(opts.query ? { queryStringParameters: Object.fromEntries(new URLSearchParams(opts.query)) } : {}),
    headers: { host: 'api.wafgap.com', ...opts.headers },
    requestContext: {
      accountId: '1', apiId: 'x', domainName: 'api.wafgap.com', requestId: 'r', routeKey: '$default', stage: '$default', time: '', timeEpoch: 0,
      http: { method, path: rawPath, protocol: 'HTTP/1.1', sourceIp: '203.0.113.9', userAgent: 'GitHub-Hookshot/1' },
    },
    isBase64Encoded: opts.base64 ?? false,
    ...(opts.body ? { body: opts.base64 ? opts.body.toString('base64') : opts.body.toString('utf8') } : {}),
  };
}

test('SECURITY: webhook HMAC verifies over the exact bytes when API Gateway base64-encodes the body', async () => {
  const app = testApp(db, { githubWebhookSecret: WEBHOOK_SECRET });
  const handler = lambdaHandler(app);
  const u = await seedUser(db, users);
  const installationId = randomInt(1_000_000, 2 ** 47);
  await db.insertInto('github_installations').values({ user_id: u.userId, installation_id: installationId, account_login: 'acme', account_type: 'User' }).execute();

  // Non-ASCII bytes: a re-encoding anywhere would change the HMAC.
  const body = Buffer.from(JSON.stringify({ action: 'suspend', installation: { id: installationId }, sender: { login: 'Zoë ✓' } }), 'utf8');
  const sig = `sha256=${createHmac('sha256', WEBHOOK_SECRET).update(body).digest('hex')}`;
  const headers = { 'content-type': 'application/json', 'x-github-event': 'installation', 'x-hub-signature-256': sig };

  const bad = await handler(httpApiEvent('POST', '/github/webhook', { headers: { ...headers, 'x-hub-signature-256': `sha256=${'0'.repeat(64)}` }, body, base64: true }) as never, {} as never);
  assert.equal(bad.statusCode, 401);
  const ok = await handler(httpApiEvent('POST', '/github/webhook', { headers, body, base64: true }) as never, {} as never);
  assert.equal(ok.statusCode, 204, ok.body);
  const row = await db.selectFrom('github_installations').select('suspended_at').where('installation_id', '=', installationId).executeTakeFirstOrThrow();
  assert.ok(row.suspended_at, 'the verified event was applied');
  const plain = await handler(httpApiEvent('POST', '/github/webhook', { headers, body }) as never, {} as never);
  assert.equal(plain.statusCode, 204, 'a non-base64 body verifies too');
  await app.close();
});

test('API through the adapter: auth required, query values with commas stay single strings', async () => {
  const app = testApp(db);
  const handler = lambdaHandler(app);
  const u = await seedUser(db, users);
  const pid = await seedProject(db, u.userId);
  const unauth = await handler(httpApiEvent('GET', `/projects/${pid}/events`) as never, {} as never);
  assert.equal(unauth.statusCode, 401);
  const res = await handler(
    httpApiEvent('GET', `/projects/${pid}/events`, { query: 'path=/a,b&limit=5', headers: { authorization: `Bearer ${sessionToken(u.clerkId)}` } }) as never,
    {} as never,
  );
  assert.equal(res.statusCode, 200, res.body);
  assert.deepEqual(JSON.parse(res.body).items, []);
  await app.close();
});
