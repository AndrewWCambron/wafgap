import { generateKeyPairSync } from 'node:crypto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { GetWebIdentityTokenCommand } from '@aws-sdk/client-sts';
import { loadWorkerConfig } from '../src/config.js';
import { ANTHROPIC_AUDIENCE, STS_TOKEN_SECONDS, anthropicAuth, stsIdentityToken } from '../src/llm/anthropic.js';

const FED = { ruleId: 'fdrl_01TESTTESTTEST', organizationId: '00000000-0000-4000-8000-000000000000', serviceAccountId: 'svac_01TESTTESTTEST', workspaceId: 'wrkspc_01TESTTESTTEST' };

test('STS identity token: Anthropic audience, RS256, 300 s, and a new token on every call (jti is single-use)', async () => {
  const sent: unknown[] = [];
  let n = 0;
  const sts = { send: async (cmd: unknown) => (sent.push(cmd), { WebIdentityToken: `jwt-${++n}` }) };
  const provider = stsIdentityToken(sts as never);
  assert.equal(await provider(), 'jwt-1');
  assert.equal(await provider(), 'jwt-2');
  assert.equal(sent.length, 2);
  for (const cmd of sent) {
    assert.ok(cmd instanceof GetWebIdentityTokenCommand);
    assert.deepEqual(cmd.input, { Audience: [ANTHROPIC_AUDIENCE], SigningAlgorithm: 'RS256', DurationSeconds: STS_TOKEN_SECONDS });
  }
  assert.equal(ANTHROPIC_AUDIENCE, 'https://api.anthropic.com');
  assert.equal(STS_TOKEN_SECONDS, 300, 'the IAM policy caps DurationSeconds at 300');
  await assert.rejects(async () => stsIdentityToken({ send: async () => ({}) } as never)(), /returned no token/);
});

test('federation: exchanges the AWS token at /v1/oauth/token for the configured rule; no API key is used', async () => {
  const calls: Array<{ url: string; body: Record<string, unknown> }> = [];
  const fakeFetch = (async (url: string | URL, init?: RequestInit) => {
    calls.push({ url: String(url), body: JSON.parse(String(init?.body)) });
    return new Response(JSON.stringify({ access_token: 'sk-ant-oat01-test', token_type: 'Bearer', expires_in: 600 }), { status: 200, headers: { 'content-type': 'application/json' } });
  }) as typeof fetch;
  const auth = anthropicAuth({ apiKey: 'sk-ant-ignored', federation: { ...FED, identityToken: () => 'aws-jwt', fetch: fakeFetch } });
  assert.equal(auth.apiKey, undefined, 'federation wins over LLM_API_KEY');
  assert.ok(auth.credentials);
  const token = await auth.credentials();
  assert.equal(token.token, 'sk-ant-oat01-test');
  assert.ok(token.expiresAt && token.expiresAt > Date.now() / 1000);
  assert.equal(calls.length, 1);
  assert.equal(calls[0]!.url, 'https://api.anthropic.com/v1/oauth/token');
  assert.equal(calls[0]!.body.grant_type, 'urn:ietf:params:oauth:grant-type:jwt-bearer');
  assert.equal(calls[0]!.body.assertion, 'aws-jwt');
  assert.equal(calls[0]!.body.federation_rule_id, FED.ruleId);
  assert.equal(calls[0]!.body.organization_id, FED.organizationId);
  assert.equal(calls[0]!.body.service_account_id, FED.serviceAccountId);
  assert.equal(calls[0]!.body.workspace_id, FED.workspaceId);

  assert.deepEqual(anthropicAuth({ apiKey: 'sk-ant-x' }), { apiKey: 'sk-ant-x' });
  assert.deepEqual(anthropicAuth({}), {}, 'local dev: the SDK resolves credentials itself');
});

test('worker config: federation replaces LLM_API_KEY in production; IDs validated and set together', () => {
  const prod = {
    NODE_ENV: 'production',
    DATABASE_URL: 'postgresql://x',
    QUEUE_URL: 'https://sqs.us-east-1.amazonaws.com/1/q',
    KMS_KEY_ARN: 'arn:aws:kms:us-east-1:111111111111:key/00000000-0000-0000-0000-000000000000',
    GITHUB_APP_CLIENT_ID: 'Iv23liTEST',
    GITHUB_APP_PRIVATE_KEY: generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs1', format: 'pem' }).toString(),
  };
  const fedEnv = { ANTHROPIC_FEDERATION_RULE_ID: FED.ruleId, ANTHROPIC_ORGANIZATION_ID: FED.organizationId, ANTHROPIC_WORKSPACE_ID: FED.workspaceId };
  assert.throws(() => loadWorkerConfig(prod), /LLM_API_KEY: required in production unless ANTHROPIC_FEDERATION_RULE_ID is set/);
  assert.equal(loadWorkerConfig({ ...prod, ...fedEnv }).ANTHROPIC_FEDERATION_RULE_ID, FED.ruleId);
  assert.equal(loadWorkerConfig({ ...prod, LLM_API_KEY: 'sk-ant-x' }).LLM_API_KEY, 'sk-ant-x');
  assert.throws(() => loadWorkerConfig({ ...prod, ANTHROPIC_FEDERATION_RULE_ID: FED.ruleId }), /together/);
  assert.throws(() => loadWorkerConfig({ ...prod, ...fedEnv, ANTHROPIC_FEDERATION_RULE_ID: 'rule-1' }), /fdrl_/);
  assert.throws(() => loadWorkerConfig({ ...prod, ...fedEnv, ANTHROPIC_WORKSPACE_ID: 'default' }), /wrkspc_/);
});
