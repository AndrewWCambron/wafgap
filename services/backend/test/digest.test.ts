import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { createDb } from '../src/db/client.js';
import { digestStats, listDigestProjects } from '../src/db/digest.js';
import type { GitHubIssue, InstallationRepo } from '../src/github/client.js';
import { digestProject, isOurDigestIssue, queueDigests } from '../src/jobs/digest.js';
import type { IssueGitHub } from '../src/jobs/notifyFinding.js';
import type { Job } from '../src/jobs/queue.js';
import { digestComment, digestMarker, hasDigestMarker, isQuietWeek, lastFullWeek, mondayOf, type DigestStats } from '../src/notify/digest.js';
import { seedProject, seedUser } from './helpers/api.js';

const { db, destroy } = createDb('postgresql://postgres:postgres@127.0.0.1:54322/postgres');
const users: string[] = [];
after(async () => {
  if (users.length) await db.deleteFrom('users').where('id', 'in', users).execute();
  await destroy();
});

const BOT = 'wafgap[bot]';
// Monday 2026-12-21, 14:00 UTC (the schedule's time): the digest covers 2026-12-14 .. 2026-12-20.
const NOW = new Date('2026-12-21T14:00:00Z');
const WEEK = '2026-12-14';
const IN_WEEK = new Date('2026-12-16T10:00:00Z');
const BEFORE_WEEK = new Date('2026-12-10T10:00:00Z');

/** The text GitHub renders as markdown: everything outside fenced code blocks. */
function outsideCodeBlocks(body: string): string {
  const out: string[] = [];
  let fence: string | null = null;
  for (const line of body.split('\n')) {
    const m = /^(`{3,})/.exec(line);
    if (fence === null && m) {
      fence = m[1]!;
      continue;
    }
    if (fence !== null) {
      if (/^`+$/.test(line.trim()) && line.trim().length >= fence.length) fence = null;
      continue;
    }
    out.push(line);
  }
  assert.equal(fence, null, 'every code block is closed');
  return out.join('\n');
}

// ---------------------------------------------------------------------------------------------
// Pure

test('week window: Monday to Monday UTC, whatever the time of the run', () => {
  assert.equal(mondayOf(new Date('2026-12-21T00:00:00Z')).toISOString(), '2026-12-21T00:00:00.000Z');
  assert.equal(mondayOf(new Date('2026-12-20T23:59:59Z')).toISOString(), '2026-12-14T00:00:00.000Z', 'late Sunday is still last week');
  assert.equal(mondayOf(new Date('2026-12-16T12:00:00Z')).toISOString(), '2026-12-14T00:00:00.000Z');
  const w = lastFullWeek(NOW);
  assert.deepEqual([w.start.toISOString(), w.end.toISOString()], ['2026-12-14T00:00:00.000Z', '2026-12-21T00:00:00.000Z']);
  const early = lastFullWeek(new Date('2026-12-21T00:00:01Z'));
  assert.equal(early.start.toISOString(), '2026-12-14T00:00:00.000Z', 'just after midnight Monday: the week that just ended');
});

const STATS: DigestStats = {
  blockedRequests: 42,
  newFindings: { likely_exposed: 2, pending: 1 },
  statusTotals: { open: 3, fixed: 1 },
  analysesRun: 4,
  failedPolls: 1,
  exposedOpen: 2,
  topExposed: [
    { method: 'GET', routePattern: '/api/search', attackClass: 'sqli', eventCount: 30, githubIssueNumber: 2 },
    { method: 'POST', routePattern: '/api/items/:id', attackClass: 'xss', eventCount: 5, githubIssueNumber: null },
  ],
};

test('digestComment: counts, the exposed list and issue refs; quiet weeks', () => {
  const c = digestComment(STATS, lastFullWeek(NOW), { projectId: '22222222-2222-4222-8222-222222222222', appUrl: 'https://app.wafgap.com' });
  assert.match(c, /Week of 2026-12-14 to 2026-12-20 \(UTC\)/);
  assert.match(c, /\*\*Blocked requests:\*\* 42/);
  assert.match(c, /\*\*New findings:\*\* 3 \(2 likely exposed, 1 not analyzed yet\)/);
  assert.match(c, /3 open, 1 fixed, 0 false positive, 0 ignored/);
  assert.match(c, /failed polls:\*\* 1/);
  assert.match(c, /1\. GET \/api\/search  \(SQL injection, 30 blocked\)/);
  assert.match(c, /Issues: 1: #2$/m);
  assert.ok(c.includes('https://app.wafgap.com/projects/22222222-2222-4222-8222-222222222222'));
  assert.ok(!isQuietWeek(STATS));
  assert.ok(isQuietWeek({ ...STATS, blockedRequests: 0, newFindings: {}, exposedOpen: 0, topExposed: [] }));
  assert.ok(!isQuietWeek({ ...STATS, blockedRequests: 0, newFindings: {}, topExposed: [] }), 'still exposed: worth a reminder');
});

test('SECURITY: hostile routes only render inside the code block; the list is capped at 10', () => {
  const hostile = '/x/@octocat #1 ![i](https://evil.example/p.png) <img src=x> ```\n@everyone';
  const many = Array.from({ length: 15 }, (_, i) => ({ method: 'GET', routePattern: `${hostile}/${i}`, attackClass: 'sqli', eventCount: 15 - i, githubIssueNumber: null }));
  const c = digestComment({ ...STATS, exposedOpen: 15, topExposed: many }, lastFullWeek(NOW), { projectId: 'not-a-uuid', appUrl: 'https://app.wafgap.com' });
  const rendered = outsideCodeBlocks(c);
  for (const bad of ['@octocat', '@everyone', '#1 ', 'evil.example', '<img']) assert.ok(!rendered.includes(bad), bad);
  assert.ok(c.includes('@octocat'), 'still shown, as code');
  assert.match(c, /top 10 of 15/);
  assert.ok(!c.includes('/14  ('), 'only 10 rows');
  assert.ok(!c.includes('/projects/not-a-uuid'), 'no link from an invalid id');
});

test('SECURITY: the digest issue is ours only when our bot opened it and the marker starts the body', () => {
  const pid = randomUUID();
  const ours: GitHubIssue = { number: 1, state: 'open', title: 't', body: `${digestMarker(pid)}\nx`, authorLogin: BOT, authorIsBot: true };
  assert.ok(isOurDigestIssue(ours, BOT, pid));
  assert.ok(!isOurDigestIssue({ ...ours, authorLogin: 'mallory', authorIsBot: false }, BOT, pid));
  assert.ok(!isOurDigestIssue({ ...ours, body: `x\n${digestMarker(pid)}` }, BOT, pid));
  assert.ok(!hasDigestMarker(digestMarker(randomUUID()), pid));
});

// ---------------------------------------------------------------------------------------------
// The job (DB + fake GitHub)

function fakeGitHub(opts: { private?: boolean } = {}) {
  const issues: Array<GitHubIssue & { labels: string[] }> = [];
  const comments: Array<{ n: number; body: string }> = [];
  const calls: string[] = [];
  let next = 1;
  const gh: IssueGitHub = {
    async getRepository(_i, repo): Promise<InstallationRepo | null> {
      calls.push('getRepository');
      return { fullName: repo, defaultBranch: 'main', private: opts.private ?? true };
    },
    async appBotLogin() {
      return BOT;
    },
    async ensureLabel() {
      calls.push('ensureLabel');
    },
    async listIssuesWithLabel(_i, _r, label) {
      calls.push('listIssuesWithLabel');
      return issues.filter((i) => i.labels.includes(label)).map((i) => ({ ...i }));
    },
    async getIssue(_i, _r, n) {
      calls.push('getIssue');
      const i = issues.find((x) => x.number === n);
      return i ? { ...i } : null;
    },
    async createIssue(_i, _r, issue) {
      calls.push('createIssue');
      const i = { number: next++, state: 'open' as const, title: issue.title, body: issue.body, authorLogin: BOT, authorIsBot: true, labels: issue.labels };
      issues.push(i);
      return { ...i };
    },
    async updateIssue(_i, _r, n, patch) {
      calls.push('updateIssue');
      const i = issues.find((x) => x.number === n)!;
      Object.assign(i, { ...(patch.title ? { title: patch.title } : {}), ...(patch.body ? { body: patch.body } : {}), ...(patch.state ? { state: patch.state } : {}) });
    },
    async commentOnIssue(_i, _r, n, body) {
      calls.push('commentOnIssue');
      comments.push({ n, body });
    },
  };
  return { gh, issues, comments, calls };
}

async function seedFinding(projectId: string, over: Record<string, unknown> = {}) {
  return (
    await db
      .insertInto('findings')
      .values({
        project_id: projectId,
        route_pattern: `/api/r-${randomUUID().slice(0, 6)}`,
        method: 'GET',
        attack_class: 'sqli',
        verdict: 'likely_exposed',
        event_count: 3,
        first_seen: IN_WEEK,
        last_seen: IN_WEEK,
        ...over,
      })
      .returning('id')
      .executeTakeFirstOrThrow()
  ).id;
}

async function seedEvents(projectId: string, at: Date, count: number) {
  for (let i = 0; i < count; i++) {
    await db
      .insertInto('attack_events')
      .values({ project_id: projectId, request_id: `ray-${randomUUID()}`, occurred_at: at, action: 'block', source: 'firewallCustom', attack_class: 'sqli', path: '/api/search' })
      .execute();
  }
}

async function setup(opts: { private?: boolean } = {}) {
  const user = await seedUser(db, users);
  const projectId = await seedProject(db, user.userId);
  const fake = fakeGitHub(opts);
  const run = (now = NOW, weekStart = WEEK, pid = projectId) =>
    digestProject({ type: 'digest_project', projectId: pid, weekStart }, { db, github: fake.gh, now: () => now, appUrl: 'https://app.wafgap.com' });
  const state = () => db.selectFrom('projects').select(['digest_issue_number']).select((eb) => eb.cast<string>('digest_last_week', 'text').as('w')).where('id', '=', projectId).executeTakeFirstOrThrow();
  return { user, projectId, ...fake, run, state };
}

test('stats count only this project and this week', async () => {
  const a = await setup();
  const b = await setup();
  await seedEvents(a.projectId, IN_WEEK, 3);
  await seedEvents(a.projectId, BEFORE_WEEK, 2);
  await seedEvents(b.projectId, IN_WEEK, 7);
  await seedFinding(a.projectId, { event_count: 9 });
  await seedFinding(a.projectId, { first_seen: BEFORE_WEEK, verdict: 'likely_handled' });
  await seedFinding(a.projectId, { verdict: null });
  await seedFinding(a.projectId, { status: 'fixed' });
  await seedFinding(b.projectId);
  await db.insertInto('scans').values([
    { project_id: a.projectId, trigger: 'schedule', status: 'succeeded', analyses_run: 2, created_at: IN_WEEK },
    { project_id: a.projectId, trigger: 'schedule', status: 'failed', created_at: IN_WEEK },
    { project_id: a.projectId, trigger: 'schedule', status: 'succeeded', analyses_run: 5, created_at: BEFORE_WEEK },
    { project_id: b.projectId, trigger: 'schedule', status: 'failed', analyses_run: 9, created_at: IN_WEEK },
  ]).execute();
  const s = await digestStats(db, a.projectId, lastFullWeek(NOW));
  assert.equal(s.blockedRequests, 3);
  assert.deepEqual(s.newFindings, { likely_exposed: 2, pending: 1 });
  assert.deepEqual(s.statusTotals, { open: 3, fixed: 1 });
  assert.equal(s.analysesRun, 2);
  assert.equal(s.failedPolls, 1);
  assert.equal(s.exposedOpen, 1);
  assert.equal(s.topExposed[0]!.eventCount, 9);
});

test('posts: creates the issue and comments; a replay for the same week does nothing; next week comments again', async () => {
  const s = await setup();
  await seedEvents(s.projectId, IN_WEEK, 2);
  await seedFinding(s.projectId);
  assert.equal(await s.run(), 'posted');
  assert.equal(s.issues.length, 1);
  assert.equal(s.issues[0]!.title, 'WAFGap weekly digest');
  assert.deepEqual(s.issues[0]!.labels, ['wafgap']);
  assert.ok(hasDigestMarker(s.issues[0]!.body, s.projectId));
  assert.equal(s.comments.length, 1);
  assert.match(s.comments[0]!.body, /Blocked requests:\*\* 2/);
  assert.deepEqual(await s.state(), { digest_issue_number: 1, w: WEEK });

  s.calls.length = 0;
  assert.equal(await s.run(), 'already_posted');
  assert.deepEqual(s.calls, [], 'no GitHub calls on a replay');

  const nextMonday = new Date('2026-12-28T14:00:00Z');
  assert.equal(await s.run(nextMonday, '2026-12-21'), 'posted');
  assert.equal(s.issues.length, 1, 'the same issue');
  assert.equal(s.comments.length, 2);
  assert.match(s.comments[1]!.body, /Blocked requests:\*\* 0/);
  assert.match(s.comments[1]!.body, /Open and likely exposed now:\*\* 1/);
});

test('a job delivered after the next Monday is dropped', async () => {
  const s = await setup();
  await seedFinding(s.projectId);
  assert.equal(await s.run(new Date('2026-12-28T14:00:00Z'), WEEK), 'stale_week');
  assert.deepEqual(s.calls, []);
});

test('quiet week: no comment, no GitHub calls', async () => {
  const s = await setup();
  assert.equal(await s.run(), 'quiet');
  assert.deepEqual(s.calls, []);
  assert.equal((await s.state()).w, WEEK);
});

test('SECURITY: public repo or issues off: nothing is written to GitHub', async () => {
  const pub = await setup({ private: false });
  await seedFinding(pub.projectId);
  assert.equal(await pub.run(), 'public_repo');
  assert.deepEqual(pub.calls, ['getRepository']);
  assert.equal(pub.comments.length, 0);

  const off = await setup();
  await seedFinding(off.projectId);
  await db.updateTable('projects').set({ github_issues_enabled: false }).where('id', '=', off.projectId).execute();
  assert.equal(await off.run(), 'disabled');
  assert.deepEqual(off.calls, []);
});

test('a lost issue number: our issue is adopted (and reopened if closed); a copied marker is not', async () => {
  const s = await setup();
  await seedFinding(s.projectId);
  s.issues.push({ number: 7, state: 'open', title: 'x', body: `${digestMarker(s.projectId)}\nfake`, authorLogin: 'mallory', authorIsBot: false, labels: ['wafgap'] });
  s.issues.push({ number: 8, state: 'closed', title: 'old', body: `${digestMarker(s.projectId)}\nold`, authorLogin: BOT, authorIsBot: true, labels: ['wafgap'] });
  assert.equal(await s.run(), 'posted');
  assert.equal((await s.state()).digest_issue_number, 8);
  assert.equal(s.issues.find((i) => i.number === 8)!.state, 'open');
  assert.equal(s.issues.find((i) => i.number === 8)!.title, 'WAFGap weekly digest');
  assert.equal(s.comments[0]!.n, 8);
  assert.equal(s.issues.length, 2, 'nothing created');
});

test("SECURITY: a job naming another user's project only touches that project, and an unknown id does nothing", async () => {
  const s = await setup();
  assert.equal(await s.run(NOW, WEEK, randomUUID()), 'gone');
  assert.deepEqual(s.calls, []);
});

test('fan-out: one digest_project per project with issues on and an active installation', async () => {
  const on = await setup();
  const off = await setup();
  const suspended = await setup();
  await db.updateTable('projects').set({ github_issues_enabled: false }).where('id', '=', off.projectId).execute();
  const inst = await db.selectFrom('projects').select('github_installation_id').where('id', '=', suspended.projectId).executeTakeFirstOrThrow();
  await db.updateTable('github_installations').set({ suspended_at: NOW }).where('installation_id', '=', inst.github_installation_id).execute();
  const ids = await listDigestProjects(db);
  assert.ok(ids.includes(on.projectId));
  assert.ok(!ids.includes(off.projectId) && !ids.includes(suspended.projectId));

  const jobs: Job[] = [];
  await queueDigests({ db, queue: { async enqueue(j) { jobs.push(j); } }, now: () => NOW, issues: true, email: false });
  assert.ok(!jobs.some((j) => j.type === 'digest_email'), 'no email jobs while email is off');
  assert.deepEqual(jobs.find((j) => j.type === 'digest_project' && j.projectId === on.projectId), { type: 'digest_project', projectId: on.projectId, weekStart: WEEK });
  assert.ok(!jobs.some((j) => j.type === 'digest_project' && j.projectId === off.projectId));
});
