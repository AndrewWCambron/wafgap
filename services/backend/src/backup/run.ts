/**
 * One backup: pg_dump to a temporary file, check that it is a readable dump of our tables, upload.
 * Nothing is uploaded unless every step succeeded, so an object in the bucket is a usable backup.
 */
import { spawn } from 'node:child_process';
import { createReadStream } from 'node:fs';
import { mkdtemp, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Readable } from 'node:stream';
import { SUPABASE_ROOT_CA } from '../db/supabaseCa.js';
import { checkListing, dumpArgs, pgEnv } from './postgres.js';

export interface BackupDeps {
  databaseUrl: string;
  now: () => Date;
  /** Runs a program and returns its stdout; rejects unless it exits with 0. */
  exec: (command: string, args: string[], env: Record<string, string>) => Promise<string>;
  put: (key: string, body: Readable, bytes: number) => Promise<void>;
}

/** db/2026/12/22/wafgap-20261222T043700Z.dump */
export function backupKey(now: Date): string {
  const iso = now.toISOString();
  return `db/${iso.slice(0, 10).replaceAll('-', '/')}/wafgap-${iso.slice(0, 19).replace(/[-:]/g, '')}Z.dump`;
}

export async function runBackup({ databaseUrl, now, exec, put }: BackupDeps): Promise<{ key: string; bytes: number }> {
  const dir = await mkdtemp(join(tmpdir(), 'wafgap-backup-'));
  try {
    const ca = join(dir, 'ca.crt');
    const file = join(dir, 'db.dump');
    await writeFile(ca, SUPABASE_ROOT_CA);
    const env = pgEnv(databaseUrl, ca);
    await exec('pg_dump', dumpArgs(file), env);
    checkListing(await exec('pg_restore', ['--list', file], {}));
    const { size: bytes } = await stat(file);
    const key = backupKey(now());
    await put(key, createReadStream(file), bytes);
    return { key, bytes };
  } finally {
    // Lambda reuses /tmp between runs: never leave a copy of the database there.
    await rm(dir, { recursive: true, force: true });
  }
}

/** Errors carry the exit code and libpq's own message (which never has the password). */
export const execProgram: BackupDeps['exec'] = (command, args, env) =>
  new Promise((resolve, reject) => {
    const child = spawn(command, args, { env: { PATH: process.env.PATH, LD_LIBRARY_PATH: process.env.LD_LIBRARY_PATH, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8').on('data', (d: string) => (stdout += d));
    child.stderr.setEncoding('utf8').on('data', (d: string) => (stderr = (stderr + d).slice(-500)));
    child.on('error', reject);
    child.on('close', (code) => (code === 0 ? resolve(stdout) : reject(new Error(`${command} exited with ${code}: ${stderr.trim()}`))));
  });
