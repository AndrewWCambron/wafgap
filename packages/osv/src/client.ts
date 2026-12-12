import { fetchWithRetry, type RetryOptions } from '@wafgap/shared';
import { clipSummary, collectPackages, type AffectedPackage } from './normalize.js';
import { OSV_ID_RE, OsvErrorSchema, OsvVulnSchema, type OsvVuln } from './schemas.js';

export const OSV_API = 'https://api.osv.dev/v1';
export const MAX_ALIAS_LOOKUPS = 5;
export const MAX_RESPONSE_BYTES = 5 * 1024 * 1024;
export const REQUEST_TIMEOUT_MS = 10_000;
export const FOUND_TTL_MS = 24 * 60 * 60 * 1000;
export const NOT_FOUND_TTL_MS = 60 * 60 * 1000;
export const MAX_CACHE_ENTRIES = 500;

export type OsvErrorKind = 'http' | 'network' | 'schema' | 'input';

export class OsvApiError extends Error {
  override readonly name = 'OsvApiError';
  constructor(
    readonly kind: OsvErrorKind,
    message: string,
    readonly status?: number,
  ) {
    super(message);
  }
}

export interface VulnPackages {
  queriedId: string;
  /** False when OSV has no record of the queried ID (e.g. closed-source products). */
  found: boolean;
  aliases: string[];
  /** Records that were read: the queried one plus the aliases that exist. */
  advisoryIds: string[];
  summary: string | null;
  packages: AffectedPackage[];
}

export interface OsvClientOptions {
  fetch?: typeof fetch;
  endpoint?: string;
  retry?: RetryOptions;
  now?: () => number;
}

export interface OsvClient {
  getVulnPackages(id: string): Promise<VulnPackages>;
}

type CacheEntry = { at: number; value: OsvVuln | null };

export function createOsvClient(opts: OsvClientOptions = {}): OsvClient {
  const doFetch = opts.fetch ?? fetch;
  const endpoint = opts.endpoint ?? OSV_API;
  const now = opts.now ?? Date.now;
  const cache = new Map<string, CacheEntry>();

  function cached(id: string): OsvVuln | null | undefined {
    const hit = cache.get(id);
    if (!hit) return undefined;
    const ttl = hit.value ? FOUND_TTL_MS : NOT_FOUND_TTL_MS;
    if (now() - hit.at > ttl) {
      cache.delete(id);
      return undefined;
    }
    return hit.value;
  }

  function remember(id: string, value: OsvVuln | null): void {
    if (cache.size >= MAX_CACHE_ENTRIES) cache.delete(cache.keys().next().value!);
    cache.set(id, { at: now(), value });
  }

  /** One record, or null if OSV has none. Throws OsvApiError on anything else. */
  async function getVuln(id: string): Promise<OsvVuln | null> {
    if (!OSV_ID_RE.test(id)) throw new OsvApiError('input', 'invalid vulnerability id');
    const hit = cached(id);
    if (hit !== undefined) return hit;

    let res: Response;
    try {
      res = await fetchWithRetry(
        () => doFetch(`${endpoint}/vulns/${encodeURIComponent(id)}`, { signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) }),
        { ...opts.retry, now },
      );
    } catch {
      throw new OsvApiError('network', `network error fetching ${id}`);
    }

    const length = Number(res.headers.get('content-length') ?? '0');
    if (length > MAX_RESPONSE_BYTES) {
      await res.body?.cancel().catch(() => {});
      throw new OsvApiError('schema', `response for ${id} too large`, res.status);
    }
    const text = await res.text();
    if (text.length > MAX_RESPONSE_BYTES) throw new OsvApiError('schema', `response for ${id} too large`, res.status);

    let body: unknown;
    try {
      body = JSON.parse(text);
    } catch {
      throw new OsvApiError(res.ok ? 'schema' : 'http', `non-JSON response for ${id}`, res.status);
    }

    if (res.status === 404) {
      const err = OsvErrorSchema.safeParse(body);
      if (err.success && err.data.code === 5) {
        remember(id, null);
        return null;
      }
      throw new OsvApiError('http', `unexpected 404 for ${id}`, 404);
    }
    if (!res.ok) throw new OsvApiError('http', `OSV returned ${res.status} for ${id}`, res.status);

    const parsed = OsvVulnSchema.safeParse(body);
    if (!parsed.success) throw new OsvApiError('schema', `invalid OSV record for ${id}`, res.status);
    if (parsed.data.id !== id) throw new OsvApiError('schema', `OSV returned ${parsed.data.id} for ${id}`, res.status);
    remember(id, parsed.data);
    return parsed.data;
  }

  return {
    async getVulnPackages(id: string): Promise<VulnPackages> {
      const root = await getVuln(id);
      if (!root) {
        return { queriedId: id, found: false, aliases: [], advisoryIds: [], summary: null, packages: [] };
      }
      // Follow aliases one hop: package ranges for a CVE usually live in its GHSA record.
      // `related` is not followed: it lists different vulnerabilities.
      const aliases = [...new Set(root.aliases ?? [])].filter((a) => a !== id && OSV_ID_RE.test(a));
      const records: OsvVuln[] = [root];
      for (const alias of aliases.slice(0, MAX_ALIAS_LOOKUPS)) {
        const rec = await getVuln(alias);
        if (rec) records.push(rec);
      }
      const summary = records.map((r) => r.summary).find((s) => s);
      return {
        queriedId: id,
        found: true,
        aliases,
        advisoryIds: records.map((r) => r.id),
        summary: clipSummary(summary),
        packages: collectPackages(records),
      };
    },
  };
}
