import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { sql } from 'kysely';
import { createDb, parseInt8 } from '../src/db/client.js';
import { ConfigError, loadConfig } from '../src/config.js';

/**
 * These tests need the local Supabase database (`pnpm db:start`). They never touch the cloud:
 * the URL is the local default and can't be overridden by .env.
 */
const LOCAL_URL = 'postgresql://postgres:postgres@127.0.0.1:54322/postgres';
const { db, pool, destroy } = createDb(LOCAL_URL);

before(async () => {
  try {
    await sql`select 1`.execute(db);
  } catch {
    throw new Error('Local database not reachable at 127.0.0.1:54322. Run `pnpm db:start` (Docker must be running).');
  }
});
after(() => destroy());

/** Runs `fn` in a transaction that is always rolled back. */
async function rollback(fn: (trx: typeof db) => Promise<void>) {
  const ROLLBACK = Symbol('rollback');
  await db
    .transaction()
    .execute(async (trx) => {
      await fn(trx as unknown as typeof db);
      throw ROLLBACK;
    })
    .catch((e) => {
      if (e !== ROLLBACK) throw e;
    });
}

test('typed queries run against the local schema', async () => {
  await rollback(async (trx) => {
    const user = await trx
      .insertInto('users')
      .values({ clerk_user_id: 'user_db_test' })
      .returning(['id', 'created_at'])
      .executeTakeFirstOrThrow();
    assert.match(user.id, /^[0-9a-f-]{36}$/);
    assert.ok(user.created_at instanceof Date);

    const rows = await trx.selectFrom('projects').select(['id', 'hostnames']).where('user_id', '=', user.id).execute();
    assert.deepEqual(rows, []);
  });
});

test('int8 columns come back as numbers', async () => {
  await rollback(async (trx) => {
    const user = await trx.insertInto('users').values({ clerk_user_id: 'user_int8' }).returning('id').executeTakeFirstOrThrow();
    const inst = await trx
      .insertInto('github_installations')
      .values({ user_id: user.id, installation_id: 123_456_789_012, account_login: 'me', account_type: 'User' })
      .returning('installation_id')
      .executeTakeFirstOrThrow();
    assert.equal(inst.installation_id, 123_456_789_012);
    assert.equal(typeof inst.installation_id, 'number');
  });
});

test('int8 values beyond 2^53 throw instead of losing precision', async () => {
  assert.throws(() => parseInt8('9007199254740993'), RangeError);
  assert.equal(parseInt8('9007199254740991'), Number.MAX_SAFE_INTEGER);
  await assert.rejects(sql`select 9007199254740993::int8 as n`.execute(db), RangeError);
});

test('the pool defaults to one connection', () => {
  assert.equal(pool.options.max, 1);
});

test('SECURITY: config errors name the variable, never the value', () => {
  const secret = 'hunter2-SECRET';
  for (const DATABASE_URL of [`mysql://u:${secret}@h/db`, `postgresql://u:${secret}@[bad`, undefined]) {
    assert.throws(
      () => loadConfig({ DATABASE_URL }),
      (e: unknown) => {
        assert.ok(e instanceof ConfigError);
        assert.match(e.message, /DATABASE_URL/);
        assert.ok(!e.message.includes(secret) && !String(e.stack).includes(secret));
        return true;
      },
    );
  }
  assert.equal(loadConfig({ DATABASE_URL: LOCAL_URL }).DATABASE_URL, LOCAL_URL);
});

test('SECURITY: a failed login does not echo the password', async () => {
  const secret = 'wrong-SECRET-pw';
  const bad = createDb(`postgresql://postgres:${secret}@127.0.0.1:54322/postgres`);
  try {
    await assert.rejects(sql`select 1`.execute(bad.db), (e: unknown) => {
      const text = `${(e as Error).message} ${(e as Error).stack} ${JSON.stringify(e)}`;
      assert.ok(!text.includes(secret), 'password leaked in driver error');
      return true;
    });
  } finally {
    await bad.destroy();
  }
});
