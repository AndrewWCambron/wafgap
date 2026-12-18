import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, randomInt, randomUUID } from 'node:crypto';
import { sql } from 'kysely';
import { createDb } from '../src/db/client.js';
import {
  createTokenCipher,
  CredentialDecryptError,
  decryptingSlackWebhookSource,
  decryptingTokenSource,
  DEV_KEY_ID,
  DevTokenCipher,
  KmsTokenCipher,
  MAX_CREDENTIAL_CHARS,
  type KmsApi,
} from '../src/crypto/index.js';
import { UpstreamError } from '../src/errors.js';

const TOKEN = 'cf-SECRET-token-AbC123xyz456_0987654321';
const KEY = randomBytes(32).toString('base64');
const P1 = randomUUID();
const P2 = randomUUID();
const CF = 'waf-credential' as const;
const SLACK = 'slack-webhook' as const;
const SLACK_URL = 'https://hooks.slack.com/services/T000/B000/SeCrEtSlackPath123';
const ARN = 'arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab';

// --- dev cipher -----------------------------------------------------------------------------

test('dev cipher: round trip; random IV; ciphertext does not contain the token', async () => {
  const c = new DevTokenCipher(KEY);
  const a = await c.encrypt(TOKEN, { projectId: P1, purpose: 'waf-credential' });
  const b = await c.encrypt(TOKEN, { projectId: P1, purpose: 'waf-credential' });
  assert.equal(a.keyId, DEV_KEY_ID);
  assert.notDeepEqual(a.ciphertext, b.ciphertext);
  assert.ok(!a.ciphertext.includes(Buffer.from(TOKEN)));
  assert.equal(await c.decrypt(a, { projectId: P1, purpose: 'waf-credential' }), TOKEN);
});

test('dev cipher: wrong project, tampering, other key, unknown version and foreign key id all fail', async () => {
  const c = new DevTokenCipher(KEY);
  const s = await c.encrypt(TOKEN, { projectId: P1, purpose: 'waf-credential' });
  const fails = async (p: Promise<unknown>) => assert.rejects(p, CredentialDecryptError);

  await fails(c.decrypt(s, { projectId: P2, purpose: 'waf-credential' }));
  for (const i of [1, 13, 29, s.ciphertext.length - 1]) {
    const t = Buffer.from(s.ciphertext);
    t[i]! ^= 1;
    await fails(c.decrypt({ ...s, ciphertext: t }, { projectId: P1, purpose: 'waf-credential' }));
  }
  await fails(new DevTokenCipher(randomBytes(32).toString('base64')).decrypt(s, { projectId: P1, purpose: 'waf-credential' }));
  const v2 = Buffer.from(s.ciphertext);
  v2[0] = 2;
  await fails(c.decrypt({ ...s, ciphertext: v2 }, { projectId: P1, purpose: 'waf-credential' }));
  await fails(c.decrypt({ ...s, ciphertext: Buffer.alloc(0) }, { projectId: P1, purpose: 'waf-credential' }));
  await fails(c.decrypt({ ...s, keyId: ARN }, { projectId: P1, purpose: 'waf-credential' }));
});

test('SECURITY: dev cipher binds the purpose: a Slack URL and a Cloudflare token never decrypt as each other', async () => {
  const c = new DevTokenCipher(KEY);
  const slack = await c.encrypt(SLACK_URL, { projectId: P1, purpose: SLACK });
  assert.equal(await c.decrypt(slack, { projectId: P1, purpose: SLACK }), SLACK_URL);
  await assert.rejects(c.decrypt(slack, { projectId: P1, purpose: CF }), CredentialDecryptError);
  await assert.rejects(c.decrypt(slack, { projectId: P2, purpose: SLACK }), CredentialDecryptError);
  const cf = await c.encrypt(TOKEN, { projectId: P1, purpose: CF });
  await assert.rejects(c.decrypt(cf, { projectId: P1, purpose: SLACK }), CredentialDecryptError);
  // An unknown purpose is refused before any crypto (a typo must not create a new binding).
  await assert.rejects(c.encrypt(TOKEN, { projectId: P1, purpose: 'other' as typeof CF }), /purpose/);
});

test('SECURITY: dev cipher refuses to exist in production', () => {
  assert.throws(() => new DevTokenCipher(KEY, { nodeEnv: 'production' }), /production/);
  const prev = process.env.NODE_ENV;
  process.env.NODE_ENV = 'production';
  try {
    assert.throws(() => new DevTokenCipher(KEY), /production/, 'even if the caller forgets to pass nodeEnv');
  } finally {
    process.env.NODE_ENV = prev;
  }
});

test('dev cipher: bad keys and bad inputs are refused', async () => {
  for (const k of ['', 'short', randomBytes(16).toString('base64'), randomBytes(33).toString('base64'), 'not base64 at all!!']) {
    assert.throws(() => new DevTokenCipher(k), (e: Error) => /DEV_TOKEN_KEY/.test(e.message) && (k === '' || !e.message.includes(k)));
  }
  const c = new DevTokenCipher(KEY);
  await assert.rejects(c.encrypt('', { projectId: P1, purpose: 'waf-credential' }), RangeError);
  await assert.rejects(c.encrypt('x'.repeat(MAX_CREDENTIAL_CHARS + 1), { projectId: P1, purpose: 'waf-credential' }), RangeError);
  await assert.rejects(c.encrypt(TOKEN, { projectId: 'not-a-uuid', purpose: 'waf-credential' }), /UUID/);
});

// --- KMS cipher (fake KMS) --------------------------------------------------------------------

function fakeKms(over: Partial<KmsApi> = {}) {
  const calls: Array<{ op: string; input: Record<string, unknown> }> = [];
  // "Encrypts" by storing plaintext under a random handle, keyed by context: enough to check the
  // inputs and the context binding, like KMS does.
  const store = new Map<string, { plaintext: Buffer; ctx: string }>();
  const kms: KmsApi = {
    async encrypt(input) {
      calls.push({ op: 'encrypt', input });
      const handle = randomUUID();
      store.set(handle, { plaintext: Buffer.from(input.Plaintext), ctx: JSON.stringify(input.EncryptionContext) });
      return { CiphertextBlob: Buffer.from(handle), KeyId: input.KeyId };
    },
    async decrypt(input) {
      calls.push({ op: 'decrypt', input });
      const hit = store.get(Buffer.from(input.CiphertextBlob).toString());
      if (!hit || hit.ctx !== JSON.stringify(input.EncryptionContext)) {
        throw Object.assign(new Error(`InvalidCiphertextException: details ${TOKEN}`), { name: 'InvalidCiphertextException' });
      }
      return { Plaintext: hit.plaintext, KeyId: input.KeyId };
    },
    ...over,
  };
  return { kms, calls };
}

test('KMS cipher: sends KeyId and the project context on both calls; round trip', async () => {
  const { kms, calls } = fakeKms();
  const c = new KmsTokenCipher(kms, ARN);
  const s = await c.encrypt(TOKEN, { projectId: P1, purpose: 'waf-credential' });
  assert.equal(s.keyId, ARN);
  assert.equal(await c.decrypt(s, { projectId: P1, purpose: 'waf-credential' }), TOKEN);
  const ctx = { purpose: 'waf-credential', projectId: P1 };
  assert.deepEqual(calls.map((c) => [c.op, c.input.KeyId, c.input.EncryptionContext]), [
    ['encrypt', ARN, ctx],
    ['decrypt', ARN, ctx],
  ]);
});

test('KMS cipher: the Slack purpose is in the encryption context (IAM conditions name it)', async () => {
  const { kms, calls } = fakeKms();
  const c = new KmsTokenCipher(kms, ARN);
  const s = await c.encrypt(SLACK_URL, { projectId: P1, purpose: SLACK });
  assert.equal(await c.decrypt(s, { projectId: P1, purpose: SLACK }), SLACK_URL);
  await assert.rejects(c.decrypt(s, { projectId: P1, purpose: CF }), CredentialDecryptError);
  assert.deepEqual(calls[0]!.input.EncryptionContext, { purpose: 'slack-webhook', projectId: P1 });
});

test('KMS cipher: wrong project is a decrypt error without upstream text', async () => {
  const c = new KmsTokenCipher(fakeKms().kms, ARN);
  const s = await c.encrypt(TOKEN, { projectId: P1, purpose: 'waf-credential' });
  await assert.rejects(c.decrypt(s, { projectId: P2, purpose: 'waf-credential' }), (e: Error) => e instanceof CredentialDecryptError && !e.message.includes(TOKEN));
});

test('SECURITY: KMS cipher refuses dev and foreign key ids before calling KMS', async () => {
  const { kms, calls } = fakeKms();
  const c = new KmsTokenCipher(kms, ARN);
  const dev = await new DevTokenCipher(KEY).encrypt(TOKEN, { projectId: P1, purpose: 'waf-credential' });
  await assert.rejects(c.decrypt(dev, { projectId: P1, purpose: 'waf-credential' }), CredentialDecryptError);
  await assert.rejects(c.decrypt({ ciphertext: Buffer.from('x'), keyId: ARN.replace('1234abcd', '9999abcd') }, { projectId: P1, purpose: 'waf-credential' }), CredentialDecryptError);
  assert.equal(calls.length, 0);
});

test('KMS cipher: outages are UpstreamError naming only the AWS error class', async () => {
  const boom = async () => {
    throw Object.assign(new Error(`throttled; plaintext ${TOKEN}`), { name: 'ThrottlingException' });
  };
  const c = new KmsTokenCipher(fakeKms({ encrypt: boom, decrypt: boom }).kms, ARN);
  await assert.rejects(c.encrypt(TOKEN, { projectId: P1, purpose: 'waf-credential' }), (e: Error) => e instanceof UpstreamError && e.message === 'kms_encrypt_failed:ThrottlingException');
  await assert.rejects(
    c.decrypt({ ciphertext: Buffer.from('x'), keyId: ARN }, { projectId: P1, purpose: 'waf-credential' }),
    (e: Error) => e instanceof UpstreamError && e.message === 'kms_decrypt_failed:ThrottlingException',
  );
  // A response from a different key is not trusted.
  const other = new KmsTokenCipher(fakeKms({ encrypt: async () => ({ CiphertextBlob: Buffer.from('x'), KeyId: 'arn:other' }) }).kms, ARN);
  await assert.rejects(other.encrypt(TOKEN, { projectId: P1, purpose: 'waf-credential' }), UpstreamError);
  assert.throws(() => new KmsTokenCipher(fakeKms().kms, 'alias/my-key'), /ARN/);
});

// --- factory --------------------------------------------------------------------------------

test('SECURITY: createTokenCipher never falls back to the dev cipher in production', () => {
  const { kms } = fakeKms();
  assert.throws(() => createTokenCipher({ NODE_ENV: 'production', DEV_TOKEN_KEY: KEY }, { kms }), /KMS_KEY_ARN/);
  assert.ok(createTokenCipher({ NODE_ENV: 'production', DEV_TOKEN_KEY: KEY, KMS_KEY_ARN: ARN }, { kms }) instanceof KmsTokenCipher);
  assert.ok(createTokenCipher({ NODE_ENV: 'development', DEV_TOKEN_KEY: KEY }, { kms }) instanceof DevTokenCipher);
  assert.ok(createTokenCipher({ NODE_ENV: 'development', KMS_KEY_ARN: ARN }, { kms }) instanceof KmsTokenCipher);
  assert.throws(() => createTokenCipher({ NODE_ENV: 'development' }, { kms }), /DEV_TOKEN_KEY/);
});

// --- through the database -------------------------------------------------------------------

const { db, destroy } = createDb('postgresql://postgres:postgres@127.0.0.1:54322/postgres');
const users: string[] = [];
before(async () => {
  await sql`select 1`.execute(db);
});
after(async () => {
  if (users.length) await db.deleteFrom('users').where('id', 'in', users).execute();
  await destroy();
});

async function insertProject(id: string, stored: { ciphertext: Buffer; keyId: string }) {
  const user = await db.insertInto('users').values({ clerk_user_id: `user_c${randomUUID().replace(/-/g, '')}` }).returning('id').executeTakeFirstOrThrow();
  users.push(user.id);
  const installationId = randomInt(1_000_000, 2 ** 47);
  await db.insertInto('github_installations').values({ user_id: user.id, installation_id: installationId, account_login: 'me', account_type: 'User' }).execute();
  await db
    .insertInto('projects')
    .values({
      id,
      user_id: user.id,
      name: 'crypto',
      provider: 'cloudflare',
      cf_zone_id: 'e'.repeat(32),
      credential_ciphertext: stored.ciphertext,
      credential_key_id: stored.keyId,
      github_installation_id: installationId,
      github_repo: `me/c-${randomUUID().slice(0, 8)}`,
      hostnames: ['c.example.com'],
    })
    .execute();
}

test('SECURITY: stored credential is ciphertext; decrypts for its own project only', async () => {
  const cipher = new DevTokenCipher(KEY);
  const id1 = randomUUID();
  const id2 = randomUUID();
  const s1 = await cipher.encrypt(TOKEN, { projectId: id1, purpose: 'waf-credential' });
  await insertProject(id1, s1);
  // A copy of project 1's ciphertext in project 2's row (DB tampering, a bad migration...).
  await insertProject(id2, s1);

  const { rows } = await sql<{ hit: boolean }>`
    select position(${Buffer.from(TOKEN)} in credential_ciphertext) > 0 as hit from projects where id = ${id1}`.execute(db);
  assert.equal(rows[0]!.hit, false, 'plaintext is not in the stored bytes');

  const source = decryptingTokenSource(db, cipher);
  assert.equal(await source({ id: id1 }), TOKEN);
  await assert.rejects(source({ id: id2 }), CredentialDecryptError, 'a moved ciphertext does not decrypt');
  await assert.rejects(source({ id: randomUUID() }), /project not found/);
});

test('SECURITY: stored Slack URL is ciphertext; decrypts for its own project only; never the CF column', async () => {
  const cipher = new DevTokenCipher(KEY);
  const id1 = randomUUID();
  const id2 = randomUUID();
  const id3 = randomUUID();
  await insertProject(id1, await cipher.encrypt(TOKEN, { projectId: id1, purpose: CF }));
  await insertProject(id2, await cipher.encrypt(TOKEN, { projectId: id2, purpose: CF }));
  await insertProject(id3, await cipher.encrypt(TOKEN, { projectId: id3, purpose: CF }));
  const s1 = await cipher.encrypt(SLACK_URL, { projectId: id1, purpose: SLACK });
  const set = (id: string, v: { ciphertext: Buffer; keyId: string }) =>
    db.updateTable('projects').set({ slack_webhook_ciphertext: v.ciphertext, slack_webhook_key_id: v.keyId }).where('id', '=', id).execute();
  await set(id1, s1);
  await set(id2, s1); // copied into another project's row

  const { rows } = await sql<{ hit: boolean }>`
    select position(${Buffer.from('hooks.slack.com')} in slack_webhook_ciphertext) > 0 as hit from projects where id = ${id1}`.execute(db);
  assert.equal(rows[0]!.hit, false, 'plaintext is not in the stored bytes');

  const source = decryptingSlackWebhookSource(cipher);
  assert.equal(await source(db, { id: id1 }), SLACK_URL);
  await assert.rejects(source(db, { id: id2 }), CredentialDecryptError, 'a moved ciphertext does not decrypt');
  assert.equal(await source(db, { id: id3 }), null, 'no webhook');
  // The Cloudflare credential source can't be pointed at it either: different purpose.
  await assert.rejects(cipher.decrypt(s1, { projectId: id1, purpose: CF }), CredentialDecryptError);
  // Half a pair is refused by the schema.
  await assert.rejects(db.updateTable('projects').set({ slack_webhook_key_id: null }).where('id', '=', id1).execute(), /projects_slack_webhook_pair/);
});
