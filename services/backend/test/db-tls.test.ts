import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer, type AddressInfo, type Server } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { TLSSocket } from 'node:tls';
import pg from 'pg';
import { createDb } from '../src/db/client.js';
import { connectionConfig, isLocalDatabaseUrl } from '../src/db/connection.js';
import { SUPABASE_ROOT_CA } from '../src/db/supabaseCa.js';

/** Loopback, but not one of the hosts we treat as local, so TLS is required. */
const HOST = '127.0.0.2';
const PASSWORD = 'hunter2-do-not-leak';
const REMOTE = `postgresql://u:${PASSWORD}@aws-0-us-east-1.pooler.supabase.com:6543/postgres`;

let dir: string;
const pem = (name: string) => readFileSync(join(dir, name), 'utf8');
/** A self-signed certificate (its own CA) for one IP address. */
function makeCert(name: string, ip: string) {
  execFileSync(
    'openssl',
    ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '2', '-subj', `/CN=${name}`,
      '-addext', `subjectAltName=IP:${ip}`, '-keyout', join(dir, `${name}.key`), '-out', join(dir, `${name}.crt`)],
    { stdio: 'ignore' },
  );
}
before(() => {
  dir = mkdtempSync(join(tmpdir(), 'wafgap-tls-'));
  makeCert('good', HOST);
  makeCert('otherhost', '192.0.2.1');
});
after(() => rmSync(dir, { recursive: true, force: true }));

/** Speaks just enough Postgres: answers the SSLRequest, then records what the client sends. */
async function fakePostgres(cert: string | null) {
  const seen = { plaintext: '', encrypted: '' };
  const server: Server = createServer((socket) => {
    socket.on('error', () => {});
    socket.once('data', (first) => {
      const isSslRequest = first.length === 8 && first.readInt32BE(4) === 80877103;
      if (!isSslRequest) seen.plaintext += first.toString('latin1');
      if (!isSslRequest || !cert) {
        socket.on('data', (d) => (seen.plaintext += d.toString('latin1')));
        return void socket.write('N');
      }
      socket.write('S');
      const tls = new TLSSocket(socket, { isServer: true, cert: pem(`${cert}.crt`), key: pem(`${cert}.key`) });
      tls.on('error', () => {});
      tls.on('data', (d) => {
        seen.encrypted += d.toString('latin1');
        tls.end();
      });
    });
  });
  await new Promise<void>((resolve) => server.listen(0, HOST, resolve));
  return {
    seen,
    url: (query = '') => `postgresql://u:${PASSWORD}@${HOST}:${(server.address() as AddressInfo).port}/postgres${query}`,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

async function connectError(url: string, ca?: string): Promise<Error & { code?: string }> {
  const client = new pg.Client({ ...connectionConfig(url, ca), connectionTimeoutMillis: 5000 });
  client.on('error', () => {});
  try {
    await client.connect();
  } catch (e) {
    return e as Error;
  } finally {
    await client.end().catch(() => {});
  }
  throw new Error('the fake server never completes a login');
}

test('SECURITY: a remote database without TLS is refused before anything is sent', async () => {
  for (const query of ['', '?sslmode=disable', '?ssl=0', '?sslmode=prefer&uselibpqcompat=true']) {
    const s = await fakePostgres(null);
    try {
      assert.match((await connectError(s.url(query))).message, /does not support SSL/, query);
      assert.equal(s.seen.plaintext, '', query);
    } finally {
      await s.close();
    }
  }
});

test('SECURITY: an untrusted certificate is refused, even if the URL asks to skip verification', async () => {
  for (const query of ['', '?sslmode=no-verify', '?ssl=no-verify', '?sslmode=require&uselibpqcompat=true']) {
    const s = await fakePostgres('good');
    try {
      assert.match((await connectError(s.url(query))).code ?? '', /SELF_SIGNED|UNABLE_TO_VERIFY/, query);
      assert.deepEqual(s.seen, { plaintext: '', encrypted: '' }, query);
    } finally {
      await s.close();
    }
  }
});

test('SECURITY: a trusted certificate for another host is refused', async () => {
  const s = await fakePostgres('otherhost');
  try {
    assert.equal((await connectError(s.url(), pem('otherhost.crt'))).code, 'ERR_TLS_CERT_ALTNAME_INVALID');
    assert.deepEqual(s.seen, { plaintext: '', encrypted: '' });
  } finally {
    await s.close();
  }
});

test('a trusted certificate for the right host connects: the login goes out encrypted only', async () => {
  const s = await fakePostgres('good');
  try {
    await connectError(s.url(), pem('good.crt'));
    assert.match(s.seen.encrypted, /user\0u\0/);
    assert.equal(s.seen.plaintext, '');
  } finally {
    await s.close();
  }
});

test('SECURITY: createDb itself requires TLS for a remote host', async () => {
  const s = await fakePostgres(null);
  const { pool, destroy } = createDb(s.url());
  try {
    await assert.rejects(pool.query('select 1'), /does not support SSL/);
    assert.equal(s.seen.plaintext, '');
  } finally {
    await destroy();
    await s.close();
  }
});

test('the URL keeps its credentials and other parameters; only TLS ones go', () => {
  assert.equal(connectionConfig(REMOTE).connectionString, REMOTE);
  assert.equal(connectionConfig(`${REMOTE}?sslmode=require&application_name=x&sslrootcert=/x`).connectionString, `${REMOTE}?application_name=x`);
});

test('SECURITY: only this machine counts as local; ?host= cannot disguise a remote one', () => {
  const local = 'postgresql://postgres:postgres@127.0.0.1:54322/postgres';
  assert.deepEqual(connectionConfig(local), { connectionString: local });
  for (const url of [`${local}?host=db.example.com`, 'postgresql://u:p@127.0.0.1.evil.com/db', 'postgresql:///db', REMOTE]) {
    assert.equal(isLocalDatabaseUrl(url), false, url);
    assert.ok(connectionConfig(url).ssl, url);
  }
});

test('the bundled CA is the Supabase root and is not about to expire', () => {
  const ca = new X509Certificate(SUPABASE_ROOT_CA);
  assert.equal(ca.fingerprint256, '80:70:25:AD:50:D4:ED:21:9D:2C:9C:7D:29:9C:00:4F:82:4E:B0:0C:F7:F6:5A:FE:F6:07:D0:7B:72:E6:CA:FA');
  assert.ok(ca.ca);
  // Fails about six months early, while there is time to add the new root.
  assert.ok(Date.parse(ca.validTo) - Date.now() > 180 * 24 * 60 * 60_000, `expires ${ca.validTo}`);
});
