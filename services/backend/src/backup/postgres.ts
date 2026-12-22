/** Shared by the nightly backup and the restore tool: how pg_dump and pg_restore connect, and what they cover. */
import { isLocalDatabaseUrl } from '../db/connection.js';

/** Our tables, and the record of which migrations made them. */
export const BACKUP_SCHEMAS = ['public', 'supabase_migrations'] as const;
/**
 * Dumped without rows: raw blocked requests can hold visitors' personal data and expire after 30
 * days anyway. Findings keep their own counts (DECISIONS #63). Daily analysis counts keep user and zone
 * ids for about two days after deletion; in a backup they would stay for 14 (DECISIONS #66).
 */
export const TABLES_WITHOUT_ROWS = ['public.attack_events', 'public.analysis_usage'] as const;

/**
 * libpq settings for a database URL. In the environment, never in arguments, so the password can't
 * show up in a process list. Same rule as `db/connection.ts`: plaintext only for this machine,
 * otherwise the certificate and hostname are verified.
 */
export function pgEnv(databaseUrl: string, caFile: string): Record<string, string> {
  const u = new URL(databaseUrl);
  const local = isLocalDatabaseUrl(databaseUrl);
  // A ?host= would be ignored here but used by pg: refuse to guess which one is meant.
  if (u.searchParams.has('host') || u.searchParams.has('port')) throw new Error('The database URL must not have host or port parameters');
  return {
    PGHOST: u.hostname.replace(/^\[(.+)\]$/, '$1'),
    // pg_dump needs a session. Supabase's pooler gives one on 5432; 6543 is its transaction mode.
    PGPORT: local || u.port !== '6543' ? u.port || '5432' : '5432',
    PGUSER: decodeURIComponent(u.username),
    PGPASSWORD: decodeURIComponent(u.password),
    PGDATABASE: decodeURIComponent(u.pathname.slice(1)) || 'postgres',
    PGCONNECT_TIMEOUT: '15',
    ...(local ? { PGSSLMODE: 'disable' } : { PGSSLMODE: 'verify-full', PGSSLROOTCERT: caFile }),
  };
}

/** Compressed custom format: pg_restore can list it and pick from it. */
export function dumpArgs(file: string): string[] {
  return [
    '--format=custom',
    '--no-owner',
    '--no-password',
    ...BACKUP_SCHEMAS.map((s) => `--schema=${s}`),
    ...TABLES_WITHOUT_ROWS.map((t) => `--exclude-table-data=${t}`),
    `--file=${file}`,
  ];
}

const hasRows = (listing: string, table: string) => {
  const [schema, name] = table.split('.');
  return new RegExp(`^\\d+; \\d+ \\d+ TABLE DATA ${schema} ${name}( |$)`, 'm').test(listing);
};

/** Checks `pg_restore --list` output: the tables that matter are there, the raw requests aren't. */
export function checkListing(listing: string): void {
  for (const t of ['public.users', 'public.projects', 'public.findings']) {
    if (!hasRows(listing, t)) throw new Error(`The dump has no data section for ${t}`);
  }
  for (const t of TABLES_WITHOUT_ROWS) if (hasRows(listing, t)) throw new Error(`The dump contains rows of ${t}`);
}

/**
 * The entries to restore, for `pg_restore --use-list`. A Supabase project already has `public` and
 * its default privileges, and `postgres` may not change another role's defaults.
 */
export function restorableEntries(listing: string): string {
  return listing
    .split('\n')
    .filter((l) => /^\d+;/.test(l) && !/ (SCHEMA - public|COMMENT - SCHEMA public|ACL - SCHEMA public|DEFAULT ACL) /.test(`${l} `))
    .join('\n');
}
