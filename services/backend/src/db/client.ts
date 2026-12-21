import { Kysely, PostgresDialect } from 'kysely';
import pg from 'pg';
import { connectionConfig } from './connection.js';
import type { DB } from './generated.js';

export type Database = Kysely<DB>;

const INT8_OID = 20;

/**
 * int8 (bigint, bigserial) → number. pg returns strings by default. Our int8 values
 * (attack_events.id, GitHub installation ids) fit in 2^53; throw rather than lose precision.
 */
export function parseInt8(value: string): number {
  const n = Number(value);
  if (!Number.isSafeInteger(n)) {
    throw new RangeError('int8 value exceeds Number.MAX_SAFE_INTEGER');
  }
  return n;
}

/** Per-pool type parsers: we don't mutate pg's global registry. */
const types = {
  getTypeParser(oid: number, format?: 'text' | 'binary') {
    if (oid === INT8_OID && format !== 'binary') return parseInt8;
    return pg.types.getTypeParser(oid, format as 'text');
  },
} as pg.CustomTypesConfig;

export interface CreateDbOptions {
  /**
   * Pool size. 1 per Lambda instance (services/backend/CLAUDE.md): reserved concurrency × 1
   * bounds the connections we open on the Supabase pooler.
   */
  max?: number;
  /** Idle-client errors (e.g. the pooler closed a connection). Never receives the URL. */
  onPoolError?: (err: Error) => void;
}

/**
 * Builds the Kysely client. Create it once at module scope and reuse it. A database that isn't on
 * this machine is only reached over verified TLS, whatever the URL says (`connectionConfig`).
 *
 * Supabase's transaction pooler doesn't support prepared statements. node-postgres only creates
 * one when a query has a `name`, and Kysely never names queries, so nothing needs disabling.
 * Never pass `name` to a raw pg query in this codebase.
 */
export function createDb(connectionString: string, options: CreateDbOptions = {}) {
  const pool = new pg.Pool({
    ...connectionConfig(connectionString),
    max: options.max ?? 1,
    types,
  });
  pool.on('error', (err) => options.onPoolError?.(err));

  const db = new Kysely<DB>({ dialect: new PostgresDialect({ pool }) });
  return {
    db,
    pool,
    /** Closes the pool (CLI scripts and tests; Lambda instances just freeze). */
    destroy: () => db.destroy(),
  };
}
