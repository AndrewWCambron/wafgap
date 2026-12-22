import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { checkListing, dumpArgs, pgEnv, restorableEntries } from '../src/backup/postgres.js';
import { backupKey, execProgram, runBackup, type BackupDeps } from '../src/backup/run.js';

const PASSWORD = 'p@ss/word';
const REMOTE = `postgresql://postgres.ref:${encodeURIComponent(PASSWORD)}@aws-0-us-east-1.pooler.supabase.com:6543/postgres`;
const LISTING = `;
; Archive created at 2026-12-22 04:37:00 UTC
;
5; 2615 2200 SCHEMA - public pg_database_owner
3900; 0 0 COMMENT - SCHEMA public pg_database_owner
3901; 0 0 ACL - SCHEMA public pg_database_owner
220; 1259 17000 TABLE public users postgres
225; 1259 17050 TABLE public attack_events postgres
3902; 0 0 ACL public TABLE users postgres
2100; 826 16500 DEFAULT ACL public DEFAULT PRIVILEGES FOR TABLES supabase_admin
3800; 0 17000 TABLE DATA public users postgres
3801; 0 17010 TABLE DATA public projects postgres
3802; 0 17020 TABLE DATA public findings postgres
3803; 0 17030 TABLE DATA public dependency_findings postgres
`;

test('SECURITY: a remote database is reached with the certificate and hostname verified, whatever the URL says', () => {
  for (const url of [REMOTE, `${REMOTE}?sslmode=disable`]) {
    const env = pgEnv(url, '/ca.crt');
    assert.equal(env.PGSSLMODE, 'verify-full');
    assert.equal(env.PGSSLROOTCERT, '/ca.crt');
  }
  assert.equal(pgEnv('postgresql://postgres:postgres@127.0.0.1:54322/postgres', '/ca.crt').PGSSLMODE, 'disable');
  assert.throws(() => pgEnv('postgresql://u:p@127.0.0.1/db?host=db.example.com', '/ca.crt'), /host or port/);
});

test('the session pooler port replaces the transaction one; credentials are decoded', () => {
  const env = pgEnv(REMOTE, '/ca.crt');
  assert.deepEqual([env.PGHOST, env.PGPORT, env.PGUSER, env.PGPASSWORD, env.PGDATABASE], ['aws-0-us-east-1.pooler.supabase.com', '5432', 'postgres.ref', PASSWORD, 'postgres']);
  assert.equal(pgEnv('postgresql://postgres:postgres@127.0.0.1:54322/postgres', '/ca.crt').PGPORT, '54322');
});

test('SECURITY: raw blocked requests are dumped without rows, and a dump that has them is rejected', () => {
  assert.ok(dumpArgs('/f').includes('--exclude-table-data=public.attack_events'));
  assert.ok(dumpArgs('/f').includes('--exclude-table-data=public.analysis_usage'));
  checkListing(LISTING);
  assert.throws(() => checkListing(`${LISTING}3804; 0 17040 TABLE DATA public attack_events postgres\n`), /attack_events/);
  assert.throws(() => checkListing(`${LISTING}3804; 0 17040 TABLE DATA public analysis_usage postgres\n`), /analysis_usage/);
});

test('a dump missing a table that matters is rejected', () => {
  assert.throws(() => checkListing(''), /public\.users/);
  // dependency_findings must not count as findings.
  assert.throws(() => checkListing(LISTING.replace(/^.*TABLE DATA public findings.*\n/m, '')), /public\.findings/);
});

test('restore skips what every Supabase project already has', () => {
  const entries = restorableEntries(LISTING);
  assert.ok(!/SCHEMA public|SCHEMA - public|DEFAULT ACL/.test(entries));
  assert.match(entries, /ACL public TABLE users/);
  assert.equal(entries.split('\n').length, 7);
});

test('backup keys sort by time', () => {
  assert.equal(backupKey(new Date('2026-12-22T04:37:09.123Z')), 'db/2026/12/22/wafgap-20261222T043709Z.dump');
});

/** Fakes: pg_dump writes a file, pg_restore lists it. */
function fakes(over: Partial<BackupDeps> = {}) {
  const calls: Array<{ command: string; args: string[]; env: Record<string, string> }> = [];
  const puts: Array<{ key: string; bytes: number }> = [];
  const deps: BackupDeps = {
    databaseUrl: REMOTE,
    now: () => new Date('2026-12-22T04:37:00Z'),
    exec: async (command, args, env) => {
      calls.push({ command, args, env });
      if (command === 'pg_dump') {
        assert.match(readFileSync(env.PGSSLROOTCERT!, 'utf8'), /BEGIN CERTIFICATE/);
        writeFileSync(args.find((a) => a.startsWith('--file='))!.slice(7), 'DUMP');
      }
      return LISTING;
    },
    put: async (key, body, bytes) => {
      body.resume();
      puts.push({ key, bytes });
    },
    ...over,
  };
  const workDir = () => dirname(calls[0]!.env.PGSSLROOTCERT!);
  return { deps, calls, puts, workDir };
}

test('runBackup dumps, checks and uploads, then removes its files; the password is never an argument', async () => {
  const f = fakes();
  assert.deepEqual(await runBackup(f.deps), { key: 'db/2026/12/22/wafgap-20261222T043700Z.dump', bytes: 4 });
  assert.deepEqual(f.puts, [{ key: 'db/2026/12/22/wafgap-20261222T043700Z.dump', bytes: 4 }]);
  assert.deepEqual(f.calls.map((c) => c.command), ['pg_dump', 'pg_restore']);
  assert.ok(!f.calls.some((c) => c.args.some((a) => a.includes(PASSWORD) || a.includes('p%40ss'))));
  assert.equal(existsSync(f.workDir()), false);
});

test('nothing is uploaded or left behind when the dump or its check fails', async () => {
  const good = fakes();
  for (const failing of ['pg_dump', 'pg_restore']) {
    const f = fakes();
    f.deps.exec = async (command, args, env) => {
      const out = await good.deps.exec(command, args, command === 'pg_dump' ? env : {});
      f.calls.push({ command, args, env });
      if (command === failing) {
        if (failing === 'pg_dump') throw new Error('pg_dump exited with 1: boom');
        return '';
      }
      return out;
    };
    await assert.rejects(runBackup(f.deps));
    assert.deepEqual(f.puts, []);
    assert.equal(existsSync(f.workDir()), false);
  }
  const upload = fakes({ put: async () => Promise.reject(new Error('AccessDenied')) });
  await assert.rejects(runBackup(upload.deps), /AccessDenied/);
  assert.equal(existsSync(upload.workDir()), false);
});

test('execProgram returns stdout, and rejects on a nonzero exit or a missing program', async () => {
  assert.equal(await execProgram('sh', ['-c', 'printf "$X"'], { X: 'hi' }), 'hi');
  await assert.rejects(execProgram('sh', ['-c', 'echo why >&2; exit 3'], {}), /sh exited with 3: why/);
  await assert.rejects(execProgram('wafgap-no-such-program', [], {}), /ENOENT/);
});
