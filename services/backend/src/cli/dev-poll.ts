/**
 * Dev-only (M1): poll a real Cloudflare zone into the LOCAL database.
 *
 *   pnpm --filter @wafgap/backend dev:poll -- --zone <zone id> --host test.wafgap.com [--host ...]
 *     [--repo <local checkout>]   discover Express routes from a checkout (M2)
 *     [--routes routes.json]      or give routes by hand
 *
 * Reads DATABASE_URL and CF_TEST_API_TOKEN from the repo-root .env at runtime. Refuses any
 * non-local database. The token is never stored: the dev project's ciphertext is empty.
 * Prints counts only.
 */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { z } from 'zod';
import { discoverExpressRoutes } from '@wafgap/analyzer';
import { createCloudflareClient } from '@wafgap/cloudflare';
import { loadConfig } from '../config.js';
import { createDb } from '../db/client.js';
import { ensureDevProject, isLocalDatabaseUrl } from './dev-project.js';
import { readRepoSources } from './read-repo.js';
import { pollProject } from '../jobs/pollProject.js';

const RoutesSchema = z.array(
  z.object({
    method: z.string().min(1),
    pattern: z.string().startsWith('/'),
    file: z.string().default('dev-routes.json'),
    line: z.number().int().positive().default(1),
  }),
);

// `pnpm dev:poll -- --zone ...` passes the `--` through; drop it.
const argv = process.argv.slice(2);
const { values } = parseArgs({
  args: argv[0] === '--' ? argv.slice(1) : argv,
  options: {
    zone: { type: 'string' },
    host: { type: 'string', multiple: true },
    routes: { type: 'string' },
    repo: { type: 'string' },
  },
});

function fail(message: string): never {
  console.error(message);
  process.exit(1);
}

if (!values.zone || !/^[a-f0-9]{32}$/.test(values.zone)) fail('--zone <32 hex chars> is required');
if (!values.host?.length) fail('--host <hostname> is required (repeatable)');

try {
  process.loadEnvFile(fileURLToPath(new URL('../../../../.env', import.meta.url)));
} catch {
  fail('Could not load the repo-root .env file.');
}

const config = loadConfig();
if (!isLocalDatabaseUrl(config.DATABASE_URL)) {
  fail('dev:poll only runs against the local database (DATABASE_URL must point at localhost).');
}
const token = process.env.CF_TEST_API_TOKEN;
if (!token) fail('CF_TEST_API_TOKEN must be set in .env.');

if (values.repo && values.routes) fail('use --repo or --routes, not both');
let routes = values.routes ? RoutesSchema.parse(JSON.parse(readFileSync(values.routes, 'utf8'))) : [];
if (values.repo) {
  const discovered = discoverExpressRoutes(await readRepoSources(values.repo));
  routes = discovered.routes;
  const byKind = new Map<string, number>();
  for (const w of discovered.warnings) byKind.set(w.kind, (byKind.get(w.kind) ?? 0) + 1);
  console.log(`discovered ${routes.length} routes` + (byKind.size ? ` (warnings: ${[...byKind].map(([k, n]) => `${k} ${n}`).join(', ')})` : ''));
  for (const r of routes) console.log(`  ${r.method.padEnd(6)} ${r.pattern}  ${r.file}:${r.line}`);
}
const hostnames = values.host.map((h) => h.trim().toLowerCase());

const { db, destroy } = createDb(config.DATABASE_URL);
try {
  const projectId = await ensureDevProject(db, { zoneId: values.zone, hostnames });
  for (let run = 1; ; run++) {
    const r = await pollProject(projectId, {
      db,
      now: () => new Date(),
      createCfClient: (t) => createCloudflareClient({ token: t, onWarning: (m) => console.warn(`warning: ${m}`) }),
      getCfToken: async () => token,
      getRoutes: async () => routes,
      maxFindings: config.MAX_FINDINGS_PER_PROJECT,
    });
    console.log(
      `run ${run}: fetched ${r.eventsFetched}, inserted ${r.eventsInserted}, ` +
        `dropped off-host ${r.droppedOffHost}, findings touched ${r.findingsTouched}, ` +
        `cursor ${r.cursor?.toISOString() ?? 'none'}`,
    );
    if (r.done) break;
  }

  const counts = await db
    .selectFrom('attack_events')
    .select((eb) => [
      eb.fn.countAll<number>().as('events'),
      eb.fn.count<number>('finding_id').as('matched'),
    ])
    .where('project_id', '=', projectId)
    .executeTakeFirstOrThrow();
  console.log(`project ${projectId}: ${counts.events} events stored, ${counts.matched} linked to findings`);
} finally {
  await destroy();
}
