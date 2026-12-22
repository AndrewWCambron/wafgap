/**
 * Restores a backup (src/backup) into an EMPTY database. Needs Docker, for pg_restore 17.
 *
 *   RESTORE_DATABASE_URL=postgresql://… pnpm --filter @wafgap/backend backup:restore -- --file <path.dump>
 *
 * Refuses a target whose `public` schema already has tables, so it can't overwrite anything, and
 * restores in one transaction: all or nothing. The URL comes from the environment only and is
 * never printed. See SETUP, Backups for the whole procedure.
 */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { checkListing, pgEnv, restorableEntries } from '../backup/postgres.js';
import { SUPABASE_ROOT_CA } from '../db/supabaseCa.js';

const IMAGE = 'public.ecr.aws/docker/library/postgres:17';
const fail = (message: string): never => {
  console.error(message);
  process.exit(1);
};

const { values } = parseArgs({ args: process.argv.slice(2).filter((a) => a !== '--'), options: { file: { type: 'string' } } });
const url = process.env.RESTORE_DATABASE_URL;
if (!values.file || !url) fail('Usage: RESTORE_DATABASE_URL=postgresql://… backup:restore -- --file <path.dump>');
if (!URL.canParse(url!)) fail('RESTORE_DATABASE_URL is not a valid URL');
// pnpm runs scripts in the package folder; INIT_CWD is where the user typed the command.
const file = resolve(process.env.INIT_CWD ?? '.', values.file!);
if (!statSync(file, { throwIfNoEntry: false })?.isFile()) fail(`No such file: ${file}`);

const dir = mkdtempSync(join(tmpdir(), 'wafgap-restore-'));
let ok = false;
try {
  writeFileSync(join(dir, 'ca.crt'), SUPABASE_ROOT_CA);
  const env = pgEnv(url!, '/work/ca.crt');
  const run = (...command: string[]) => {
    const r = spawnSync(
      'docker',
      // `-e NAME` without a value: Docker takes it from our environment, so nothing secret is in arguments.
      ['run', '--rm', '--quiet', '--network=host', `--user=${process.getuid?.() ?? 0}`, '-v', `${dir}:/work:ro`, '-v', `${file}:/backup.dump:ro`, ...Object.keys(env).flatMap((k) => ['-e', k]), IMAGE, ...command],
      { env: { ...process.env, ...env }, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 },
    );
    if (r.error) throw r.error;
    if (r.status !== 0) throw new Error(`${command[0]} failed: ${r.stderr.trim().slice(-1500)}`);
    return r.stdout;
  };

  const listing = run('pg_restore', '--list', '/backup.dump');
  checkListing(listing);
  writeFileSync(join(dir, 'entries'), restorableEntries(listing));

  const tables = run('psql', '-XAtc', "select count(*) from pg_class where relnamespace = 'public'::regnamespace and relkind in ('r','p')").trim();
  if (tables !== '0') throw new Error(`The target's public schema already has ${tables} tables. Restore into an empty database.`);
  // A project that has had migrations pushed keeps their record even if public was emptied.
  const history = run('psql', '-XAtc', "select count(*) from pg_namespace where nspname = 'supabase_migrations'").trim();
  if (history !== '0') throw new Error('The target already has a supabase_migrations schema. Restore into a new project without pushing migrations first.');

  console.log(`Restoring into ${env.PGHOST}:${env.PGPORT}/${env.PGDATABASE} …`);
  run('pg_restore', '--no-owner', '--no-password', '--single-transaction', '--exit-on-error', '--use-list=/work/entries', `--dbname=${env.PGDATABASE}`, '/backup.dump');
  for (const t of ['users', 'projects', 'findings', 'attack_events']) console.log(`  ${t}: ${run('psql', '-XAtc', `select count(*) from public.${t}`).trim()} rows`);
  ok = true;
} catch (e) {
  console.error((e as Error).message);
} finally {
  rmSync(dir, { recursive: true, force: true });
}
console.log(ok ? 'Restored. Now follow the steps after a restore in SETUP, Backups.' : 'Nothing was restored.');
process.exit(ok ? 0 : 1);
