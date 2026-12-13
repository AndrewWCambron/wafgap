/**
 * Opaque cursors for (timestamp DESC, id DESC) lists (CLAUDE.md → Pagination). Never OFFSET.
 * The timestamp is Postgres's own text form (microseconds): a JS Date only keeps milliseconds,
 * and a truncated cursor would skip rows.
 */
import { sql, type RawBuilder } from 'kysely';
import { z } from 'zod';
import { ValidationError } from '../errors.js';

const PG_TIMESTAMPTZ = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d{1,6})?[+-]\d{2}(?::\d{2})?$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DIGITS = /^[1-9]\d{0,15}$/;

export type IdKind = 'uuid' | 'bigint';

const CursorSchema = z.strictObject({ t: z.string().regex(PG_TIMESTAMPTZ), id: z.string().max(64) });
export type Cursor = z.infer<typeof CursorSchema>;

export function encodeCursor(t: string, id: string | number): string {
  return Buffer.from(JSON.stringify({ t, id: String(id) })).toString('base64url');
}

export function decodeCursor(value: string | undefined, idKind: IdKind): Cursor | null {
  if (value === undefined) return null;
  try {
    if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new Error('not base64url');
    const c = CursorSchema.parse(JSON.parse(Buffer.from(value, 'base64url').toString('utf8')));
    if (!(idKind === 'uuid' ? UUID : DIGITS).test(c.id)) throw new Error('bad id');
    return c;
  } catch {
    throw new ValidationError('cursor: invalid');
  }
}

/** `(ts, id) < (cursor.t, cursor.id)`: rows strictly after the cursor in DESC order. */
export function afterCursor(tsColumn: string, idColumn: string, c: Cursor, idKind: IdKind): RawBuilder<boolean> {
  const id = idKind === 'uuid' ? sql`${c.id}::uuid` : sql`${c.id}::bigint`;
  return sql<boolean>`(${sql.ref(tsColumn)}, ${sql.ref(idColumn)}) < (${c.t}::timestamptz, ${id})`;
}

/** Postgres text of a timestamp column, selected alongside each row to build the next cursor. */
export function cursorText(tsColumn: string): RawBuilder<string> {
  return sql<string>`${sql.ref(tsColumn)}::text`;
}

/** Rows were fetched with limit + 1: trim and build nextCursor from the last kept row. */
export function finishPage<R extends { cursor_t: string; id: string | number }>(rows: R[], limit: number) {
  const items = rows.slice(0, limit);
  const last = items[items.length - 1];
  return { items, nextCursor: rows.length > limit && last ? encodeCursor(last.cursor_t, last.id) : null };
}
