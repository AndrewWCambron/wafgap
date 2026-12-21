/**
 * How we connect to Postgres. Only a database on this machine may use plaintext. Anything else
 * gets TLS with the certificate and hostname verified, or no connection (DECISIONS #62).
 */
import type { PoolConfig } from 'pg';
import { SUPABASE_ROOT_CA } from './supabaseCa.js';

const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);

/** True only for a postgres URL whose host is the local machine. */
export function isLocalDatabaseUrl(url: string): boolean {
  if (!URL.canParse(url)) return false;
  const u = new URL(url);
  // pg lets ?host= override the URL's host, so it counts too.
  const hosts = [u.hostname, ...u.searchParams.getAll('host')];
  return /^postgres(ql)?:$/.test(u.protocol) && hosts.every((h) => LOCAL_HOSTS.has(h));
}

/** Every URL parameter with which pg's parser would replace or weaken our `ssl` options. */
const TLS_PARAMS = ['ssl', 'sslmode', 'sslcert', 'sslkey', 'sslrootcert', 'sslnegotiation', 'uselibpqcompat'];

/** Edits only the query, so the credentials are never re-encoded. */
function withoutTlsParams(url: string): string {
  const q = url.indexOf('?');
  if (q === -1) return url;
  const params = new URLSearchParams(url.slice(q + 1));
  for (const name of TLS_PARAMS) params.delete(name);
  const rest = params.toString();
  return url.slice(0, q) + (rest ? `?${rest}` : '');
}

/** pg connection options for a URL. `ca` is for tests. */
export function connectionConfig(url: string, ca: string = SUPABASE_ROOT_CA): Pick<PoolConfig, 'connectionString' | 'ssl'> {
  if (isLocalDatabaseUrl(url)) return { connectionString: url };
  // Explicit, so NODE_TLS_REJECT_UNAUTHORIZED=0 can't turn verification off. pg sets the servername.
  return { connectionString: withoutTlsParams(url), ssl: { ca, rejectUnauthorized: true } };
}
