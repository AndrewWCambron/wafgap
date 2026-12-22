import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { sql } from 'kysely';
import { analysisFiles, discoverRoutes, MAX_FILES, type LlmAnalysis, type LlmClient } from '@wafgap/analyzer';
import { createCloudflareClient, type ZoneSettings } from '@wafgap/cloudflare';
import type { OsvClient } from '@wafgap/osv';
import { createDb } from '../src/db/client.js';
import { utcDay } from '../src/db/analysisUsage.js';
import type { GitHubClient, RepoTree } from '../src/github/client.js';
import { createRepoReader, filesFingerprint, MAX_REPO_SOURCE_FILES, pickConfigFiles, pickLockfiles, pickManifestFiles, pickSourceFiles } from '../src/github/repo.js';
import type { Job, JobQueue } from '../src/jobs/queue.js';
import { routeForFinding } from '../src/jobs/planAnalyses.js';
import { createJobRunner, type WorkerDeps } from '../src/worker/runner.js';
import { handleSqsBatch } from '../src/worker/sqs.js';
import { seedProject, seedUser } from './helpers/api.js';

const { db, destroy } = createDb('postgresql://postgres:postgres@127.0.0.1:54322/postgres');
const users: string[] = [];
before(async () => {
  await sql`select 1`.execute(db);
});
after(async () => {
  if (users.length) await db.deleteFrom('users').where('id', 'in', users).execute();
  await destroy();
});

const NOW = new Date('2026-12-14T12:00:00Z');
const SHA = 'c'.repeat(40);
const TOKEN = 'cf-worker-test-SECRET-token-123456789';
const SETTINGS: ZoneSettings = { enabled: true, maxDuration: 172_800, maxNumberOfFields: 40, maxPageSize: 50, notOlderThan: 172_800 };

// --- the demo-style repo ------------------------------------------------------------------------
const REPO: Record<string, string> = {
  'src/app.js': "import express from 'express';\nimport api from './routes/api.js';\nconst app = express();\napp.use('/api', api);\nexport default app;\n",
  'src/routes/api.js':
    "import { Router } from 'express';\nimport { db } from '../db.js';\nconst router = Router();\n\nrouter.get('/search', (req, res) => {\n  res.json(db.prepare(\"SELECT * FROM t WHERE name LIKE '%\" + req.query.q + \"%'\").all());\n});\n\nrouter.get('/items/:id', (req, res) => {\n  res.json(db.prepare('SELECT * FROM t WHERE id = ?').get(Number(req.params.id)));\n});\nexport default router;\n",
  'src/db.js': 'export const db = {};\n',
  'node_modules/x/index.js': 'ignored',
  'package-lock.json': JSON.stringify({ lockfileVersion: 3, packages: { '': {}, 'node_modules/body-parser': { version: '1.20.2' } } }),
};

function fakeGitHub(repo: Record<string, string>, calls: string[]): GitHubClient {
  return {
    async getHeadSha() {
      calls.push('head');
      return SHA;
    },
    async getTree(): Promise<RepoTree> {
      calls.push('tree');
      return { files: Object.entries(repo).map(([path, c]) => ({ path, size: c.length })), truncated: false, skipped: 0 };
    },
    async getFileAtRef(_i: number, _r: string, path: string) {
      calls.push(`file:${path}`);
      return repo[path] ?? null;
    },
  } as unknown as GitHubClient;
}

function fakeLlm(calls: { n: number }, verdict = 'likely_exposed'): LlmClient {
  return {
    provider: 'fake',
    async analyze(prompt): Promise<LlmAnalysis> {
      calls.n++;
      assert.ok(prompt.user.includes(`untrusted_source_code_${prompt.nonce}`), 'only nonce-delimited prompts');
      return {
        kind: 'verdict',
        model: 'fake-model',
        usage: { inputTokens: 100, outputTokens: 20, cacheReadInputTokens: 5, cacheCreationInputTokens: 0 },
        raw: {
          verdict,
          confidence: 'high',
          reasoning: 'The query string is concatenated into SQL.',
          evidence: [{ file: 'src/routes/api.js', startLine: 5, endLine: 7, note: 'concatenation' }],
          suggestedFix: 'Bind a parameter.',
          injectionSuspected: false,
        },
      };
    },
  };
}

type FakeEvent = { t: string; ray: string; path: string; desc?: string; source?: string; host: string };
function cfFetch(events: FakeEvent[]) {
  return (async (_url: string, init: RequestInit) => {
    const body = JSON.parse(String(init.body));
    const json = (b: unknown) => new Response(JSON.stringify(b), { headers: { 'content-type': 'application/json' } });
    if (body.query.includes('ZoneSettings')) return json({ data: { viewer: { zones: [{ settings: { firewallEventsAdaptive: SETTINGS } }] } } });
    const f = body.variables.filter;
    const page = events
      .map((e) => ({
        datetime: `2026-12-14T${e.t}Z`, rayName: e.ray, matchIndex: 0, action: 'block', source: e.source ?? 'firewallCustom', ruleId: 'r1',
        description: e.desc ?? 'SQLi - test', clientRequestHTTPMethodName: 'GET', clientRequestHTTPHost: e.host, clientRequestPath: e.path,
        clientRequestQuery: "?q=1' or 1=1--", userAgent: 'curl/8', clientCountryName: 'DE', clientAsn: '1',
      }))
      .filter((n) => Date.parse(n.datetime) >= Date.parse(f.datetime_geq) && Date.parse(n.datetime) <= Date.parse(f.datetime_leq))
      .sort((a, b) => Date.parse(a.datetime) - Date.parse(b.datetime))
      .slice(0, body.variables.limit);
    return json({ data: { viewer: { zones: [{ firewallEventsAdaptive: page }] } } });
  }) as typeof fetch;
}

function collectingQueue(): JobQueue & { jobs: Job[] } {
  const jobs: Job[] = [];
  return { jobs, async enqueue(job) { jobs.push(job); } };
}

const fakeOsv: OsvClient = {
  async getVulnPackages(id: string) {
    return {
      queriedId: id, found: true, aliases: [], advisoryIds: ['GHSA-qwcr-r2fm-qrc7'], summary: 'body-parser DoS',
      packages: [{ ecosystem: 'npm', name: 'body-parser', purl: null, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.20.3' }] }], versions: [], versionsTruncated: false, sources: ['GHSA-qwcr-r2fm-qrc7'] }],
    };
  },
};

async function setup(opts: { limits?: { perProjectPerDay: number; perProjectPerDayPro?: number; globalPerDay: number; freePerDay?: number }; llm?: LlmClient | null; repo?: Record<string, string> } = {}) {
  const user = await seedUser(db, users);
  const projectId = await seedProject(db, user.userId);
  const host = (await db.selectFrom('projects').select('hostnames').where('id', '=', projectId).executeTakeFirstOrThrow()).hostnames[0]!;
  const ghCalls: string[] = [];
  const llmCalls = { n: 0 };
  const queue = collectingQueue();
  const events: FakeEvent[] = [
    { t: '10:00:00', ray: `a1-${projectId}`, path: '/api/search', host },
    { t: '10:01:00', ray: `a2-${projectId}`, path: '/api/search', host },
    { t: '10:02:00', ray: `a3-${projectId}`, path: '/api/items/1', host },
    { t: '10:03:00', ray: `a4-${projectId}`, path: '/nowhere', host },
  ];
  const deps: WorkerDeps = {
    db,
    email: null,
    now: () => NOW,
    queue,
    createCfClient: (token) => createCloudflareClient({ token, fetch: cfFetch(events), now: () => NOW, retry: { sleep: async () => {}, random: () => 0 } }),
    getCfToken: async () => TOKEN,
    getSlackWebhook: async () => null,
    repo: createRepoReader(fakeGitHub(opts.repo ?? REPO, ghCalls)),
    llm: opts.llm === undefined ? fakeLlm(llmCalls) : opts.llm,
    osv: fakeOsv,
    github: null,
    appUrl: null,
    maxFindings: 100,
    limits: { perProjectPerDayPro: 100, freePerDay: 1_000_000, ...(opts.limits ?? { perProjectPerDay: 20, globalPerDay: 1_000_000 }) },
    log: () => {},
  };
  return { user, projectId, host, ghCalls, llmCalls, queue, run: createJobRunner(deps), deps, events };
}

async function drain(run: (j: Job) => Promise<void>, queue: { jobs: Job[] }, type: Job['type']) {
  const mine = queue.jobs.filter((j) => j.type === type);
  queue.jobs.splice(0, queue.jobs.length, ...queue.jobs.filter((j) => j.type !== type));
  for (const j of mine) await run(j);
  return mine;
}

// --- pure helpers -------------------------------------------------------------------------------
test('source picking: skips vendored/build dirs, declarations and oversize files; tests last; capped', () => {
  const tree: RepoTree = {
    files: [
      { path: 'test/a.test.js', size: 10 },
      { path: 'src/z.ts', size: 10 },
      { path: 'node_modules/p/i.js', size: 10 },
      { path: 'dist/out.js', size: 10 },
      { path: 'src/types.d.ts', size: 10 },
      { path: 'src/huge.js', size: 2 * 1024 * 1024 },
      { path: 'README.md', size: 10 },
      { path: 'src/a.js', size: 10 },
    ],
    truncated: false,
    skipped: 0,
  };
  assert.deepEqual(pickSourceFiles(tree), { paths: ['src/a.js', 'src/z.ts', 'test/a.test.js'], skipped: 0 });
  const many: RepoTree = { files: Array.from({ length: MAX_REPO_SOURCE_FILES + 5 }, (_, i) => ({ path: `src/f${i}.js`, size: 1 })), truncated: false, skipped: 0 };
  assert.equal(pickSourceFiles(many).paths.length, MAX_REPO_SOURCE_FILES);
  assert.equal(pickSourceFiles(many).skipped, 5);
  assert.deepEqual(pickLockfiles({ files: [{ path: 'node_modules/x/package-lock.json', size: 1 }, { path: 'app/pnpm-lock.yaml', size: 1 }, { path: 'package-lock.json', size: 1 }], truncated: false, skipped: 0 }), ['app/pnpm-lock.yaml', 'package-lock.json']);
  assert.notEqual(filesFingerprint([{ path: 'a', content: 'bc' }]), filesFingerprint([{ path: 'ab', content: 'c' }]));
});

test('config picking: tsconfig/jsconfig files, shallowest first, not vendored or oversized', () => {
  const tree: RepoTree = {
    files: [
      { path: 'apps/web/tsconfig.json', size: 10 },
      { path: 'node_modules/p/tsconfig.json', size: 10 },
      { path: 'tsconfig.base.json', size: 10 },
      { path: 'jsconfig.json', size: 10 },
      { path: 'apps/web/tsconfig.huge.json', size: 1024 * 1024 },
      { path: 'apps/web/package.json', size: 10 },
    ],
    truncated: false,
    skipped: 0,
  };
  assert.deepEqual(pickConfigFiles(tree), ['jsconfig.json', 'tsconfig.base.json', 'apps/web/tsconfig.json']);
});

test('manifest picking: known manifests, shallowest first, not vendored or oversized, capped at 10', () => {
  const tree: RepoTree = {
    files: [
      { path: 'api/requirements-dev.txt', size: 10 },
      { path: 'package.json', size: 10 },
      { path: 'node_modules/x/package.json', size: 10 },
      { path: 'vendor/y/composer.json', size: 10 },
      { path: 'Gemfile.lock', size: 10 },
      { path: 'pyproject.toml', size: 1024 * 1024 },
      { path: 'svc/Pipfile', size: 10 },
    ],
    truncated: false,
    skipped: 0,
  };
  assert.deepEqual(pickManifestFiles(tree), ['package.json', 'api/requirements-dev.txt', 'svc/Pipfile']);
  const many: RepoTree = { files: Array.from({ length: 15 }, (_, i) => ({ path: `p${i}/package.json`, size: 1 })), truncated: false, skipped: 0 };
  assert.equal(pickManifestFiles(many).length, 10);
});

test('snapshot of a Next.js repo: routes discovered, and the analysis files follow @/ imports through tsconfig', async () => {
  const repo: Record<string, string> = {
    'apps/web/next.config.ts': 'export default {};\n',
    'apps/web/tsconfig.json': '{\n  // create-next-app\n  "compilerOptions": { "paths": { "@/*": ["./src/*"] } },\n}\n',
    'apps/web/src/app/api/search/route.ts': "import { db } from '@/lib/db';\nexport async function GET(req: Request) {\n  return Response.json(db.search(new URL(req.url).searchParams.get('q')));\n}\n",
    'apps/web/src/lib/db.ts': 'export const db = { search: (q: string | null) => [q] };\n',
  };
  const calls: string[] = [];
  const reader = createRepoReader(fakeGitHub(repo, calls));
  const snap = await reader.snapshot({ githubInstallationId: 1, githubRepo: 'o/r', githubDefaultBranch: 'main' }, SHA);
  assert.ok(snap.sources.some((f) => f.path === 'apps/web/tsconfig.json'), 'tsconfig read with the sources');

  const { routes } = discoverRoutes(snap.sources);
  assert.deepEqual(routes.map((r) => `${r.framework} ${r.method} ${r.pattern}`), ['nextjs GET /api/search', 'nextjs HEAD /api/search']);
  assert.deepEqual(analysisFiles(routes[0]!.file, snap.sources, MAX_FILES).map((f) => f.path), ['apps/web/src/app/api/search/route.ts', 'apps/web/src/lib/db.ts']);
});

test('finding → route: exact method, then ALL, HEAD→GET, ANY → first', () => {
  const routes = [
    { method: 'GET', pattern: '/a', file: 'g.js', line: 1 },
    { method: 'ALL', pattern: '/b', file: 'all.js', line: 1 },
  ];
  assert.equal(routeForFinding({ routePattern: '/a', method: 'GET' }, routes)?.file, 'g.js');
  assert.equal(routeForFinding({ routePattern: '/a', method: 'HEAD' }, routes)?.file, 'g.js');
  assert.equal(routeForFinding({ routePattern: '/a', method: 'ANY' }, routes)?.file, 'g.js');
  assert.equal(routeForFinding({ routePattern: '/a', method: 'POST' }, routes), undefined);
  assert.equal(routeForFinding({ routePattern: '/b', method: 'POST' }, routes)?.file, 'all.js');
});

// --- the full flow ------------------------------------------------------------------------------
test('poll → routes from GitHub → findings → analyses queued → verdicts saved, caps counted; replays change nothing', async () => {
  const s = await setup();
  await s.run({ type: 'poll_project', projectId: s.projectId });

  const findings = await db.selectFrom('findings').select(['id', 'route_pattern', 'event_count', 'verdict']).where('project_id', '=', s.projectId).orderBy('route_pattern').execute();
  assert.deepEqual(findings.map((f) => [f.route_pattern, f.event_count]), [['/api/items/:id', 1], ['/api/search', 2]], 'routes came from the repo; /nowhere matched nothing');
  assert.ok(!s.ghCalls.includes('file:node_modules/x/index.js'));

  const analyze = s.queue.jobs.filter((j) => j.type === 'analyze_finding');
  assert.equal(analyze.length, 2);
  for (const j of analyze) assert.deepEqual(j.type === 'analyze_finding' && [j.commitSha, j.files, j.framework], [SHA, ['src/routes/api.js', 'src/db.js'], 'express']);
  assert.ok(!JSON.stringify(s.queue.jobs).includes(TOKEN), 'jobs carry ids, never the token');

  await drain(s.run, s.queue, 'analyze_finding');
  assert.equal(s.llmCalls.n, 2);
  const saved = await db.selectFrom('findings').selectAll().where('project_id', '=', s.projectId).where('route_pattern', '=', '/api/search').executeTakeFirstOrThrow();
  assert.equal(saved.verdict, 'likely_exposed');
  assert.equal(saved.analyzed_commit_sha, SHA);
  assert.equal(saved.model, 'fake-model');
  assert.deepEqual(saved.code_refs, [{ file: 'src/routes/api.js', startLine: 5, endLine: 7, note: 'concatenation' }]);
  assert.equal(saved.event_count, 2, 'the verdict never changes raw counts');
  const scan = await db.selectFrom('scans').selectAll().where('project_id', '=', s.projectId).executeTakeFirstOrThrow();
  assert.deepEqual([scan.trigger, scan.analyses_run, scan.llm_input_tokens, scan.llm_output_tokens], ['schedule', 2, 210, 40]);

  // M6: each likely_exposed verdict queues one notify_finding (the fake LLM says exposed for both).
  const notify = s.queue.jobs.filter((j) => j.type === 'notify_finding');
  assert.deepEqual(notify.map((j) => j.type === 'notify_finding' && j.projectId), [s.projectId, s.projectId]);

  // Replaying the same analyze jobs (SQS is at-least-once): same files → nothing runs.
  for (const j of analyze) await s.run(j);
  assert.equal(s.llmCalls.n, 2);

  // Next poll with no new events: no routes loaded, nothing queued.
  const ghBefore = s.ghCalls.length;
  await s.run({ type: 'poll_project', projectId: s.projectId });
  assert.equal(s.ghCalls.length, ghBefore, 'a quiet poll makes no GitHub requests');
  assert.equal(s.queue.jobs.filter((j) => j.type === 'analyze_finding').length, 0);
});

test('M6: after a poll, the sweep queues notify for exposed findings without an issue, once a day', async () => {
  const s = await setup();
  await s.run({ type: 'poll_project', projectId: s.projectId });
  await drain(s.run, s.queue, 'analyze_finding');
  s.queue.jobs.length = 0;
  const run = createJobRunner({ ...s.deps, github: {} as never });
  await run({ type: 'poll_project', projectId: s.projectId });
  assert.equal(s.queue.jobs.filter((j) => j.type === 'notify_finding').length, 2, 'never notified yet');
  s.queue.jobs.length = 0;
  await db.updateTable('findings').set({ notified_at: NOW }).where('project_id', '=', s.projectId).execute();
  await run({ type: 'poll_project', projectId: s.projectId });
  assert.equal(s.queue.jobs.filter((j) => j.type === 'notify_finding').length, 0, 'looked at today: not again');
});

test('M6: issues off → analysis queues no notify; GitHub not configured → notify_finding skips the issue', async () => {
  const s = await setup();
  await db.updateTable('projects').set({ github_issues_enabled: false }).where('id', '=', s.projectId).execute();
  await s.run({ type: 'poll_project', projectId: s.projectId });
  await drain(s.run, s.queue, 'analyze_finding');
  assert.equal(s.llmCalls.n, 2);
  assert.equal(s.queue.jobs.filter((j) => j.type === 'notify_finding').length, 0);
  const fid = (await db.selectFrom('findings').select('id').where('project_id', '=', s.projectId).executeTakeFirstOrThrow()).id;
  await s.run({ type: 'notify_finding', projectId: s.projectId, findingId: fid });
});

test('changed handler code → re-analysis; unchanged → none', async () => {
  const s = await setup();
  await s.run({ type: 'poll_project', projectId: s.projectId });
  await drain(s.run, s.queue, 'analyze_finding');
  const findingId = (await db.selectFrom('findings').select('id').where('project_id', '=', s.projectId).where('route_pattern', '=', '/api/search').executeTakeFirstOrThrow()).id;
  const changed = { ...REPO, 'src/db.js': 'export const db = { safe: true };\n' };
  const s2run = createJobRunner({ ...s.deps, repo: createRepoReader(fakeGitHub(changed, [])) });
  const job: Job = { type: 'analyze_finding', projectId: s.projectId, findingId, scanId: (await db.selectFrom('scans').select('id').where('project_id', '=', s.projectId).executeTakeFirstOrThrow()).id, commitSha: SHA, files: ['src/routes/api.js', 'src/db.js'], framework: 'express' };
  await s.run(job);
  assert.equal(s.llmCalls.n, 2, 'same contents: skipped');
  await s2run(job);
  assert.equal(s.llmCalls.n, 3, 'helper changed: analyzed again');
});

test('SECURITY: daily caps are reserved before the LLM call, per project and globally', async () => {
  const s = await setup({ limits: { perProjectPerDay: 1, globalPerDay: 1_000_000 } });
  await s.run({ type: 'poll_project', projectId: s.projectId });
  const queued = s.queue.jobs.filter((j) => j.type === 'analyze_finding');
  assert.equal(queued.length, 1, 'planning stops at the remaining cap');
  await drain(s.run, s.queue, 'analyze_finding');
  assert.equal(s.llmCalls.n, 1);
  // A forged second job for the other finding is refused by the reservation.
  const other = await db.selectFrom('findings').select('id').where('project_id', '=', s.projectId).where('verdict', 'is', null).executeTakeFirstOrThrow();
  const scanId = (await db.selectFrom('scans').select('id').where('project_id', '=', s.projectId).executeTakeFirstOrThrow()).id;
  await s.run({ type: 'analyze_finding', projectId: s.projectId, findingId: other.id, scanId, commitSha: SHA, files: ['src/routes/api.js'], framework: 'express' });
  assert.equal(s.llmCalls.n, 1, 'per-project cap holds');

  // Global cap: today's total across all projects already at the limit → nothing runs.
  const used = (await db.selectFrom('analysis_usage').select('used').where('day', '=', utcDay(NOW)).where('scope', '=', 'total').executeTakeFirstOrThrow()).used;
  const g = await setup({ limits: { perProjectPerDay: 20, globalPerDay: used } });
  await g.run({ type: 'poll_project', projectId: g.projectId });
  assert.equal(g.queue.jobs.filter((j) => j.type === 'analyze_finding').length, 0);
  const gf = await db.selectFrom('findings').select('id').where('project_id', '=', g.projectId).executeTakeFirstOrThrow();
  const gs = (await db.selectFrom('scans').select('id').where('project_id', '=', g.projectId).executeTakeFirstOrThrow()).id;
  await g.run({ type: 'analyze_finding', projectId: g.projectId, findingId: gf.id, scanId: gs, commitSha: SHA, files: ['src/routes/api.js'], framework: 'express' });
  assert.equal(g.llmCalls.n, 0, 'global cap holds');
});

test("SECURITY: a job can't analyze another project's finding or charge another project's scan", async () => {
  const a = await setup();
  const b = await setup();
  await b.run({ type: 'poll_project', projectId: b.projectId });
  const bFinding = (await db.selectFrom('findings').select('id').where('project_id', '=', b.projectId).executeTakeFirstOrThrow()).id;
  const bScan = (await db.selectFrom('scans').select('id').where('project_id', '=', b.projectId).executeTakeFirstOrThrow()).id;
  await a.run({ type: 'analyze_finding', projectId: a.projectId, findingId: bFinding, scanId: bScan, commitSha: SHA, files: ['src/routes/api.js'], framework: 'express' });
  assert.equal(a.llmCalls.n, 0);
  assert.equal((await db.selectFrom('scans').select('analyses_run').where('id', '=', bScan).executeTakeFirstOrThrow()).analyses_run, 0);
});

test('handler missing at the commit → noted, no LLM call; analysis off → skipped', async () => {
  const s = await setup({ repo: { ...REPO } });
  await s.run({ type: 'poll_project', projectId: s.projectId });
  const job = s.queue.jobs.find((j) => j.type === 'analyze_finding')!;
  const gone = createJobRunner({ ...s.deps, repo: createRepoReader(fakeGitHub({ 'src/db.js': '' }, [])) });
  await gone(job);
  assert.equal(s.llmCalls.n, 0);
  const id = job.type === 'analyze_finding' ? job.findingId : '';
  assert.equal((await db.selectFrom('findings').select('analysis_note').where('id', '=', id).executeTakeFirstOrThrow()).analysis_note, 'handler_not_found');

  const off = createJobRunner({ ...s.deps, llm: null });
  await off(job);
  assert.equal(s.llmCalls.n, 0);
});

test('check_dependencies: managed CVE events → lockfile at HEAD vs OSV → exposed with the fixed version', async () => {
  const s = await setup();
  s.events.push({ t: '11:00:00', ray: `cve-${s.projectId}`, path: '/x', host: s.host, source: 'firewallManaged', desc: 'body-parser - DoS - CVE-2024-45590' });
  await s.run({ type: 'poll_project', projectId: s.projectId });
  assert.ok(s.queue.jobs.some((j) => j.type === 'check_dependencies'));
  await drain(s.run, s.queue, 'check_dependencies');
  const d = await db.selectFrom('dependency_findings').selectAll().where('project_id', '=', s.projectId).executeTakeFirstOrThrow();
  assert.equal(d.vuln_id, 'CVE-2024-45590');
  assert.equal(d.exposure, 'exposed');
  assert.equal(d.checked_commit_sha, SHA);
  assert.deepEqual((d.exposures as Array<{ name: string; fixedIn: string }>).map((e) => [e.name, e.fixedIn]), [['body-parser', '1.20.3']]);
});

test('tick queues due projects only', async () => {
  const due = await setup();
  const recent = await setup();
  const off = await setup();
  const busy = await setup();
  await db.updateTable('projects').set({ last_polled_at: new Date(NOW.getTime() - 60_000) }).where('id', '=', recent.projectId).execute();
  await db.updateTable('projects').set({ poll_enabled: false }).where('id', '=', off.projectId).execute();
  await db.insertInto('scans').values({ project_id: busy.projectId, trigger: 'manual', status: 'running', created_at: new Date() }).execute();
  const q = collectingQueue();
  await createJobRunner({ ...due.deps, queue: q })({ type: 'tick' });
  const ids = q.jobs.map((j) => (j.type === 'poll_project' ? j.projectId : ''));
  assert.ok(ids.includes(due.projectId));
  for (const p of [recent, off, busy]) assert.ok(!ids.includes(p.projectId));
});

test('prune deletes events past 30 days only', async () => {
  const s = await setup();
  const old = new Date(NOW.getTime() - 31 * 86_400_000);
  const fresh = new Date(NOW.getTime() - 29 * 86_400_000);
  await db.insertInto('attack_events').values([
    { project_id: s.projectId, request_id: `old-${randomUUID()}`, occurred_at: old, action: 'block', source: 'firewallCustom', attack_class: 'sqli', path: '/' },
    { project_id: s.projectId, request_id: `new-${randomUUID()}`, occurred_at: fresh, action: 'block', source: 'firewallCustom', attack_class: 'sqli', path: '/' },
  ]).execute();
  await s.run({ type: 'prune' });
  const left = await db.selectFrom('attack_events').select('request_id').where('project_id', '=', s.projectId).execute();
  assert.deepEqual(left.map((r) => r.request_id.split('-')[0]), ['new']);
});

test('SQS batch: malformed messages dropped, failures reported per message, body never logged', async () => {
  const logs: string[] = [];
  const ran: string[] = [];
  const res = await handleSqsBatch(
    [
      { messageId: 'm1', body: 'not json SECRET' },
      { messageId: 'm2', body: JSON.stringify({ type: 'poll_project', projectId: 'nope', token: 'SECRET' }) },
      { messageId: 'm3', body: JSON.stringify({ type: 'tick' }) },
      { messageId: 'm4', body: JSON.stringify({ type: 'prune' }) },
      { messageId: 'm5', body: JSON.stringify({ type: 'analyze_finding', projectId: randomUUID(), findingId: randomUUID(), scanId: randomUUID(), commitSha: SHA, files: ['../../etc/passwd'] }) },
    ],
    async (job) => {
      ran.push(job.type);
      if (job.type === 'prune') throw new Error('db down SECRET');
    },
    (m, meta) => logs.push(`${m} ${JSON.stringify(meta)}`),
  );
  assert.deepEqual(res, { batchItemFailures: [{ itemIdentifier: 'm4' }] });
  assert.deepEqual(ran, ['tick', 'prune']);
  assert.ok(!logs.join('\n').includes('SECRET'));
});

test('SQS batch: analyze_finding jobs queued before M8 (no framework) run as Express; unknown frameworks are dropped', async () => {
  const frameworks: string[] = [];
  const body = (extra: object) => JSON.stringify({ type: 'analyze_finding', projectId: randomUUID(), findingId: randomUUID(), scanId: randomUUID(), commitSha: SHA, files: ['app/x/route.ts'], ...extra });
  const res = await handleSqsBatch(
    [
      { messageId: 'old', body: body({}) },
      { messageId: 'next', body: body({ framework: 'nextjs' }) },
      { messageId: 'bad', body: body({ framework: 'django' }) },
    ],
    async (job) => {
      if (job.type === 'analyze_finding') frameworks.push(job.framework);
    },
    () => {},
  );
  assert.deepEqual(res, { batchItemFailures: [] });
  assert.deepEqual(frameworks, ['express', 'nextjs']);
});

test('poll stores the discovery summary: route counts per framework; manifests are not read when routes were found', async () => {
  const s = await setup({ repo: { ...REPO, 'package.json': '{"dependencies":{"express":"^5"}}' } });
  await s.run({ type: 'poll_project', projectId: s.projectId });
  const row = await db.selectFrom('projects').select('discovery').where('id', '=', s.projectId).executeTakeFirstOrThrow();
  assert.deepEqual(row.discovery, { checkedAt: NOW.toISOString(), commitSha: SHA, routes: { express: 2, nextjs: 0 }, detected: [] });
  assert.ok(!s.ghCalls.includes('file:package.json'), 'no manifest reads when routes were found');
});

test('poll of a repo with no supported routes names its framework from file names and manifests', async () => {
  const django = {
    'manage.py': 'import django\n',
    'requirements.txt': '# web\nDjango==5.1\ngunicorn\n',
    'shop/views.py': 'def search(request): ...\n',
    'tools/scripts/build.js': 'console.log(1);\n',
  };
  const s = await setup({ repo: django });
  await s.run({ type: 'poll_project', projectId: s.projectId });
  const row = await db.selectFrom('projects').select('discovery').where('id', '=', s.projectId).executeTakeFirstOrThrow();
  assert.deepEqual(row.discovery, { checkedAt: NOW.toISOString(), commitSha: SHA, routes: { express: 0, nextjs: 0 }, detected: ['django'] });
  assert.ok(s.ghCalls.includes('file:requirements.txt'));
  const findings = await db.selectFrom('findings').select('id').where('project_id', '=', s.projectId).execute();
  assert.equal(findings.length, 0, 'no routes, so no findings; the events are still stored');
});

test('a failure while saving the discovery summary never fails the poll', async () => {
  const s = await setup();
  const failing = { ...s.deps.repo!, manifests: async () => { throw new Error('boom'); } };
  const run = createJobRunner({ ...s.deps, repo: { ...failing, snapshot: async (ref, sha) => ({ ...(await s.deps.repo!.snapshot(ref, sha)), sources: [] }) } });
  await run({ type: 'poll_project', projectId: s.projectId });
  const scan = await db.selectFrom('scans').select('status').where('project_id', '=', s.projectId).executeTakeFirstOrThrow();
  assert.equal(scan.status, 'succeeded');
});

test('leftovers: findings skipped while analysis was off are analyzed on a later quiet poll; routes gone are noted once', async () => {
  const s = await setup({ llm: null });
  await s.run({ type: 'poll_project', projectId: s.projectId });
  assert.equal(s.llmCalls.n, 0);
  s.queue.jobs.length = 0;

  // Analysis back on: a poll with no new events still plans the two leftovers.
  const llmCalls = { n: 0 };
  const on = createJobRunner({ ...s.deps, llm: fakeLlm(llmCalls) });
  await on({ type: 'poll_project', projectId: s.projectId });
  const queued = s.queue.jobs.filter((j) => j.type === 'analyze_finding');
  assert.equal(queued.length, 2);
  for (const j of queued) await on(j);
  assert.equal(llmCalls.n, 2);
  const left = await db.selectFrom('findings').select('id').where('project_id', '=', s.projectId).where('verdict', 'is', null).execute();
  assert.equal(left.length, 0);

  // A finding whose route is no longer in the repo: noted, then not retried as a leftover.
  await db.insertInto('findings').values({ project_id: s.projectId, route_pattern: '/api/removed', method: 'GET', attack_class: 'sqli', event_count: 1, first_seen: NOW, last_seen: NOW }).execute();
  s.queue.jobs.length = 0;
  await on({ type: 'poll_project', projectId: s.projectId });
  assert.equal(s.queue.jobs.filter((j) => j.type === 'analyze_finding').length, 0);
  const removed = await db.selectFrom('findings').select('analysis_note').where('project_id', '=', s.projectId).where('route_pattern', '=', '/api/removed').executeTakeFirstOrThrow();
  assert.equal(removed.analysis_note, 'route_not_in_repo');
  const ghBefore = s.ghCalls.length;
  await on({ type: 'poll_project', projectId: s.projectId });
  assert.equal(s.ghCalls.length, ghBefore, 'no leftovers left: a quiet poll makes no GitHub requests');
});

test('leftovers: none planned while the day\'s cap is full (no GitHub requests either)', async () => {
  const s = await setup({ llm: null, limits: { perProjectPerDay: 0, globalPerDay: 1_000_000 } });
  await s.run({ type: 'poll_project', projectId: s.projectId });
  const ghBefore = s.ghCalls.length;
  s.queue.jobs.length = 0;
  await createJobRunner({ ...s.deps, llm: fakeLlm({ n: 0 }) })({ type: 'poll_project', projectId: s.projectId });
  assert.equal(s.queue.jobs.length, 0);
  assert.equal(s.ghCalls.length, ghBefore);
});
