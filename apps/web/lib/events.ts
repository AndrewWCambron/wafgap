/** Events explorer: URL search params → validated filters and API query. Pure: tested in test/events.test.ts. */
import { AttackClassSchema, type AttackClass } from "@wafgap/shared";

export interface EventFilters {
  path?: string;
  attackClass?: AttackClass;
  /** YYYY-MM-DD, UTC days, inclusive. */
  from?: string;
  to?: string;
}

const DAY = /^(\d{4})-(\d{2})-(\d{2})$/;
const CURSOR = /^[A-Za-z0-9_-]{1,500}$/;

function day(v: unknown): string | undefined {
  if (typeof v !== "string") return undefined;
  const m = DAY.exec(v);
  if (!m) return undefined;
  const d = new Date(`${v}T00:00:00.000Z`);
  // Rejects 2026-02-31 and friends (Date rolls them over).
  return !Number.isNaN(d.getTime()) && d.toISOString().startsWith(v) ? v : undefined;
}

type Params = Record<string, string | string[] | undefined>;

/** Unknown or invalid values are dropped, never passed through. */
export function parseEventFilters(sp: Params): { filters: EventFilters; cursor?: string } {
  const filters: EventFilters = {};
  const path = typeof sp.path === "string" ? sp.path.trim() : "";
  if (path.startsWith("/") && path.length <= 2048) filters.path = path;
  const cls = AttackClassSchema.safeParse(sp.attackClass);
  if (cls.success) filters.attackClass = cls.data;
  const from = day(sp.from);
  const to = day(sp.to);
  if (from) filters.from = from;
  if (to && (!from || to >= from)) filters.to = to;
  const cursor = typeof sp.cursor === "string" && CURSOR.test(sp.cursor) ? sp.cursor : undefined;
  return cursor ? { filters, cursor } : { filters };
}

/** The filters as they appear in the page URL (no cursor). */
export function filterParams(f: EventFilters): URLSearchParams {
  const q = new URLSearchParams();
  if (f.path) q.set("path", f.path);
  if (f.attackClass) q.set("attackClass", f.attackClass);
  if (f.from) q.set("from", f.from);
  if (f.to) q.set("to", f.to);
  return q;
}

/** The API query: whole UTC days become since/until timestamps. */
export function eventsApiQuery(f: EventFilters, cursor: string | undefined, limit = 50): URLSearchParams {
  const q = new URLSearchParams({ limit: String(limit) });
  if (f.path) q.set("path", f.path);
  if (f.attackClass) q.set("attackClass", f.attackClass);
  if (f.from) q.set("since", `${f.from}T00:00:00.000Z`);
  if (f.to) q.set("until", `${f.to}T23:59:59.999Z`);
  if (cursor) q.set("cursor", cursor);
  return q;
}
