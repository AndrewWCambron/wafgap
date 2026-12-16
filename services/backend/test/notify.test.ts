import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { createDb } from '../src/db/client.js';
import { findingsNeedingIssue } from '../src/db/notify.js';
import type { GitHubIssue, InstallationRepo } from '../src/github/client.js';
import { isOurIssue, notifyFinding, wantedIssue, type IssueGitHub } from '../src/jobs/notifyFinding.js';
import type { Job, JobQueue } from '../src/jobs/queue.js';
import { codeBlock, hasMarker, issueBody, issueMarker, issueTitle, MAX_ISSUE_BODY, type IssueFinding } from '../src/notify/issue.js';
import { seedProject, seedUser, testApp, type SeededUser } from './helpers/api.js';

const apiCall = (app: ReturnType<typeof testApp>, u: SeededUser, method: 'GET' | 'PATCH', url: string, payload?: unknown) =>
  app.inject({ method, url, headers: u.headers, ...(payload !== undefined ? { payload: payload as object } : {}) });

const { db, destroy } = createDb('postgresql://postgres:postgres@127.0.0.1:54322/postgres');
const users: string[] = [];
after(async () => {
  if (users.length) await db.deleteFrom('users').where('id', 'in', users).execute();
  await destroy();
});

const NOW = new Date('2026-12-16T12:00:00Z');
const BOT = 'wafgap[bot]';
const SHA = 'a'.repeat(40);

// ---------------------------------------------------------------------------------------------
// Rendering (pure)

/** The text GitHub would render as markdown: everything outside fenced code blocks. */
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
      if (line.trim() === fence || (line.startsWith(fence) && /^`+$/.test(line.trim()) && line.trim().length >= fence.length)) fence = null;
      continue;
    }
    out.push(line);
  }
  assert.equal(fence, null, 'every code block is closed');
  return out.join('\n');
}

const HOSTILE = [
  '@octocat please look',
  '#1 and GH-2',
  '![x](https://evil.example/pixel.png)',
  '[click](https://evil.example)',
  '<img src=x onerror=alert(1)>',
  '```\n@everyone escaped?\n```',
  '````\n<script>x</script>',
  '‮evil​',
  `${issueMarker('00000000-0000-4000-8000-000000000000')}`,
].join('\n');

function finding(over: Partial<IssueFinding> = {}): IssueFinding {
  return {
    id: '11111111-1111-4111-8111-111111111111',
    projectId: '22222222-2222-4222-8222-222222222222',
    routePattern: '/api/search',
    method: 'GET',
    attackClass: 'sqli',
    verdict: 'likely_exposed',
    confidence: 'high',
    reasoning: 'q is concatenated into SQL.',
    suggestedFix: 'Use a parameterized query.',
    codeRefs: [{ file: 'src/routes/api.js', startLine: 7, endLine: 13, note: 'string concatenation' }],
    eventCount: 3,
    firstSeen: new Date('2026-12-16T14:40:00Z'),
    lastSeen: new Date('2026-12-16T14:45:00Z'),
    analyzedCommitSha: SHA,
    injectionSuspected: false,
    ...over,
  };
}

test('codeBlock: the fence is longer than any backtick run, so the text cannot close it', () => {
  const b = codeBlock('a ``` b ```` c');
  assert.ok(b.startsWith('`````text\n'));
  assert.ok(b.endsWith('\n`````'));
  assert.equal(codeBlock('plain'), '```text\nplain\n```');
});

test('SECURITY: untrusted text (LLM reasoning, fix, notes, route) only renders inside code blocks', () => {
  const body = issueBody(
    finding({
      routePattern: `/x/${HOSTILE}`,
      reasoning: HOSTILE,
      suggestedFix: HOSTILE,
      codeRefs: [{ file: 'src/a.js', startLine: 1, endLine: 2, note: HOSTILE }],
      injectionSuspected: true,
    }),
    { repo: 'me/app', appUrl: 'https://app.wafgap.com' },
  );
  const rendered = outsideCodeBlocks(body);
  for (const bad of ['@octocat', '@everyone', '#1', 'GH-2', 'evil.example', '<img', '<script', '![', '‮', '​']) {
    assert.ok(!rendered.includes(bad), `rendered markdown contains ${JSON.stringify(bad)}`);
  }
  assert.ok(!body.includes('‮') && !body.includes('​'), 'bidi and zero-width characters are removed everywhere');
  assert.ok(body.includes('@octocat'), 'the text itself is still shown, as code');
  assert.ok(hasMarker(body, finding().id));
  assert.ok(!hasMarker(body, '00000000-0000-4000-8000-000000000000'), "another finding's marker inside the text does not count");
});

test('issueBody: facts, raw counts, commit and code links, dashboard link; capped size', () => {
  const body = issueBody(finding(), { repo: 'me/app', appUrl: 'https://app.wafgap.com' });
  assert.ok(body.startsWith(`${issueMarker(finding().id)}\n`));
  assert.match(body, /\*\*Blocked requests:\*\* 3 \(first 2026-12-16T14:40:00\.000Z/);
  assert.match(body, /\*\*Verdict:\*\* likely exposed \(confidence: high\)/);
  assert.ok(body.includes(`https://github.com/me/app/commit/${SHA}`));
  assert.ok(body.includes(`https://github.com/me/app/blob/${SHA}/src/routes/api.js#L7-L13`));
  assert.ok(body.includes('https://app.wafgap.com/projects/22222222-2222-4222-8222-222222222222/findings/11111111-1111-4111-8111-111111111111'));

  const unsafe = issueBody(finding({ analyzedCommitSha: 'not-a-sha', codeRefs: [{ file: '../etc/passwd', startLine: 1, endLine: 1, note: '' }] }), { repo: 'me/app', appUrl: null });
  assert.ok(!unsafe.includes('/commit/') && !unsafe.includes('/blob/') && !unsafe.includes('Open the finding'));

  const huge = issueBody(finding({ reasoning: 'x'.repeat(200_000), suggestedFix: 'y'.repeat(200_000) }), { repo: 'me/app', appUrl: null });
  assert.ok(huge.length <= MAX_ISSUE_BODY + 20);
  outsideCodeBlocks(huge);
});

test('SECURITY: issueTitle keeps path characters only (no @mentions or #refs) and is short', () => {
  const t = issueTitle({ method: 'POST', routePattern: '/users/@octocat/#1 <b>\n' + 'z'.repeat(500), attackClass: 'xss' });
  assert.ok(t.startsWith('WAFGap: POST /users/?octocat/?1??b??z'), t);
  assert.ok(!/[@#<>\n]/.test(t));
  assert.ok(t.length < 220);
  assert.match(t, /may be exposed to cross-site scripting \(XSS\)$/);
});

test('wantedIssue: open only while open + likely_exposed; triage and re-analysis close it', () => {
  assert.deepEqual(wantedIssue({ status: 'open', verdict: 'likely_exposed' }), { open: true });
  assert.equal((wantedIssue({ status: 'fixed', verdict: 'likely_exposed' }) as { reason: string }).reason, 'completed');
  assert.equal((wantedIssue({ status: 'false_positive', verdict: 'likely_exposed' }) as { reason: string }).reason, 'not_planned');
  assert.equal((wantedIssue({ status: 'ignored', verdict: 'likely_exposed' }) as { reason: string }).reason, 'not_planned');
  const handled = wantedIssue({ status: 'open', verdict: 'likely_handled' });
  assert.equal(handled.open, false);
  assert.match((handled as { comment: string }).comment, /likely handled/);
});

test('SECURITY: isOurIssue needs our bot as author AND the marker at the start', () => {
  const id = finding().id;
  const ours: GitHubIssue = { number: 1, state: 'open', title: 't', body: `${issueMarker(id)}\nx`, authorLogin: BOT, authorIsBot: true };
  assert.ok(isOurIssue(ours, BOT, id));
  assert.ok(!isOurIssue({ ...ours, authorLogin: 'mallory', authorIsBot: false }, BOT, id), 'a human copying the marker');
  assert.ok(!isOurIssue({ ...ours, authorLogin: 'other-app[bot]' }, BOT, id), 'another app');
  assert.ok(!isOurIssue({ ...ours, body: `hi\n${issueMarker(id)}` }, BOT, id), 'marker not at the start');
});

// ---------------------------------------------------------------------------------------------
// The job (DB + fake GitHub)

interface FakeIssue extends GitHubIssue {
  labels: string[];
  stateReason?: string;
}

function fakeGitHub(opts: { private?: boolean; repoMissing?: boolean } = {}) {
  const issues: FakeIssue[] = [];
  const calls: string[] = [];
  const comments: Array<{ n: number; body: string }> = [];
  let next = 1;
  const gh: IssueGitHub = {
    async getRepository(_i, repo): Promise<InstallationRepo | null> {
      calls.push('getRepository');
      return opts.repoMissing ? null : { fullName: repo, defaultBranch: 'main', private: opts.private ?? true };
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
      const i: FakeIssue = { number: next++, state: 'open', title: issue.title, body: issue.body, authorLogin: BOT, authorIsBot: true, labels: issue.labels };
      issues.push(i);
      return { ...i };
    },
    async updateIssue(_i, _r, n, patch) {
      calls.push(`updateIssue:${Object.keys(patch).sort().join(',')}`);
      const i = issues.find((x) => x.number === n)!;
      if (patch.title !== undefined) i.title = patch.title;
      if (patch.body !== undefined) i.body = patch.body;
      if (patch.state) i.state = patch.state;
      if (patch.state_reason) i.stateReason = patch.state_reason;
    },
    async commentOnIssue(_i, _r, n, body) {
      calls.push('commentOnIssue');
      comments.push({ n, body });
    },
  };
  return { gh, issues, calls, comments };
}

async function seedFinding(projectId: string, over: Record<string, unknown> = {}): Promise<string> {
  const r = await db
    .insertInto('findings')
    .values({
      project_id: projectId,
      route_pattern: `/api/search-${randomUUID().slice(0, 6)}`,
      method: 'GET',
      attack_class: 'sqli',
      verdict: 'likely_exposed',
      confidence: 'high',
      reasoning: 'q is concatenated into SQL.',
      suggested_fix: 'Parameterize it.',
      code_refs: JSON.stringify([{ file: 'src/routes/api.js', startLine: 7, endLine: 13, note: 'concatenation' }]),
      analyzed_commit_sha: SHA,
      event_count: 3,
      first_seen: new Date('2026-12-16T10:00:00Z'),
      last_seen: new Date('2026-12-16T11:00:00Z'),
      ...over,
    })
    .returning('id')
    .executeTakeFirstOrThrow();
  return r.id;
}

async function setup(opts: Parameters<typeof fakeGitHub>[0] = {}) {
  const user = await seedUser(db, users);
  const projectId = await seedProject(db, user.userId);
  const fake = fakeGitHub(opts);
  const run = (findingId: string, pid = projectId) =>
    notifyFinding({ type: 'notify_finding', projectId: pid, findingId }, { db, github: fake.gh, now: () => NOW, appUrl: 'https://app.wafgap.com' });
  const row = (id: string) => db.selectFrom('findings').select(['github_issue_number', 'notified_at']).where('id', '=', id).executeTakeFirstOrThrow();
  return { user, projectId, ...fake, run, row };
}

test('creates one labeled issue for an open likely_exposed finding; a replay changes nothing', async () => {
  const s = await setup();
  const fid = await seedFinding(s.projectId);
  assert.equal(await s.run(fid), 'created');
  assert.equal(s.issues.length, 1);
  assert.deepEqual(s.issues[0]!.labels, ['wafgap']);
  assert.ok(hasMarker(s.issues[0]!.body, fid));
  assert.match(s.issues[0]!.title, /^WAFGap: GET \/api\/search-/);
  assert.deepEqual(await s.row(fid), { github_issue_number: 1, notified_at: NOW });
  assert.deepEqual(s.calls, ['getRepository', 'listIssuesWithLabel', 'ensureLabel', 'createIssue']);

  s.calls.length = 0;
  assert.equal(await s.run(fid), 'unchanged');
  assert.deepEqual(s.calls, ['getRepository', 'getIssue'], 'no writes on a replay');
});

test('SECURITY: public repos never get an issue; the finding is not re-checked for a day', async () => {
  const s = await setup({ private: false });
  const fid = await seedFinding(s.projectId);
  assert.equal(await s.run(fid), 'public_repo');
  assert.equal(s.issues.length, 0);
  assert.ok(!s.calls.some((c) => c === 'createIssue' || c === 'ensureLabel'));
  assert.deepEqual(await s.row(fid), { github_issue_number: null, notified_at: NOW });
  assert.deepEqual(await findingsNeedingIssue(db, s.projectId, NOW), []);
  assert.deepEqual(await findingsNeedingIssue(db, s.projectId, new Date(NOW.getTime() + 25 * 3600 * 1000)), [fid]);
});

test('issues off for the project: nothing is touched', async () => {
  const s = await setup();
  const fid = await seedFinding(s.projectId);
  await db.updateTable('projects').set({ github_issues_enabled: false }).where('id', '=', s.projectId).execute();
  assert.equal(await s.run(fid), 'disabled');
  assert.deepEqual(s.calls, []);
});

test('triage closes the issue with one comment and the right reason; reopening the finding reopens it', async () => {
  const s = await setup();
  const fid = await seedFinding(s.projectId);
  await s.run(fid);
  for (const [status, reason] of [['fixed', 'completed'], ['false_positive', 'not_planned'], ['ignored', 'not_planned']] as const) {
    await db.updateTable('findings').set({ status }).where('id', '=', fid).execute();
    assert.equal(await s.run(fid), 'closed');
    assert.equal(s.issues[0]!.state, 'closed');
    assert.equal(s.issues[0]!.stateReason, reason);
    const n = s.comments.length;
    assert.equal(await s.run(fid), 'unchanged', 'already closed: no second comment');
    assert.equal(s.comments.length, n);
    await db.updateTable('findings').set({ status: 'open' }).where('id', '=', fid).execute();
    assert.equal(await s.run(fid), 'reopened');
    assert.equal(s.issues[0]!.state, 'open');
  }
  assert.equal(s.issues.length, 1);
});

test('re-analysis: no longer exposed closes it with the new verdict; exposed again reopens it; text changes update it', async () => {
  const s = await setup();
  const fid = await seedFinding(s.projectId);
  await s.run(fid);
  await db.updateTable('findings').set({ verdict: 'likely_handled', reasoning: 'Now parameterized.' }).where('id', '=', fid).execute();
  assert.equal(await s.run(fid), 'closed');
  assert.match(s.comments.at(-1)!.body, /likely handled/);
  assert.match(s.issues[0]!.body, /Now parameterized/);
  await db.updateTable('findings').set({ verdict: 'likely_exposed', reasoning: 'Concatenated again.' }).where('id', '=', fid).execute();
  assert.equal(await s.run(fid), 'reopened');
  await db.updateTable('findings').set({ event_count: 9 }).where('id', '=', fid).execute();
  assert.equal(await s.run(fid), 'updated');
  assert.match(s.issues[0]!.body, /Blocked requests:\*\* 9/);
});

test('never exposed and no issue: no GitHub calls at all', async () => {
  const s = await setup();
  const fid = await seedFinding(s.projectId, { verdict: 'likely_handled' });
  assert.equal(await s.run(fid), 'nothing');
  assert.deepEqual(s.calls, []);
});

test('crash after creating: the issue is found by marker and adopted, not duplicated; a copied marker is not', async () => {
  const s = await setup();
  const fid = await seedFinding(s.projectId);
  await s.run(fid);
  await db.updateTable('findings').set({ github_issue_number: null }).where('id', '=', fid).execute();
  assert.equal(await s.run(fid), 'adopted');
  assert.equal(s.issues.length, 1);
  assert.equal((await s.row(fid)).github_issue_number, 1);

  const fid2 = await seedFinding(s.projectId);
  s.issues.push({ number: 99, state: 'open', title: 'x', body: `${issueMarker(fid2)}\nfake`, authorLogin: 'mallory', authorIsBot: false, labels: ['wafgap'] });
  assert.equal(await s.run(fid2), 'created');
  assert.notEqual((await s.row(fid2)).github_issue_number, 99);
});

test('a deleted issue is replaced while the finding is still exposed', async () => {
  const s = await setup();
  const fid = await seedFinding(s.projectId);
  await s.run(fid);
  s.issues.splice(0, 1);
  assert.equal(await s.run(fid), 'created');
  assert.equal(s.issues.length, 1);
});

test("SECURITY: a job naming another project's finding does nothing", async () => {
  const a = await setup();
  const b = await setup();
  const fid = await seedFinding(b.projectId);
  assert.equal(await a.run(fid, a.projectId), 'gone');
  assert.deepEqual(a.calls, []);
  assert.equal((await a.row(fid)).github_issue_number, null);
});

test('repo not reachable through the installation: recorded, retried after a day', async () => {
  const s = await setup({ repoMissing: true });
  const fid = await seedFinding(s.projectId);
  assert.equal(await s.run(fid), 'repo_unavailable');
  assert.equal((await s.row(fid)).notified_at?.getTime(), NOW.getTime());
});

test('sweep: open likely_exposed findings without an issue, newest first, capped', async () => {
  const s = await setup();
  const exposed = await seedFinding(s.projectId);
  await seedFinding(s.projectId, { verdict: 'likely_handled' });
  await seedFinding(s.projectId, { status: 'fixed' });
  await seedFinding(s.projectId, { github_issue_number: 5 });
  assert.deepEqual(await findingsNeedingIssue(db, s.projectId, NOW), [exposed]);
});

// ---------------------------------------------------------------------------------------------
// The API queues notify on triage; it never calls GitHub itself.

test('PATCH finding status queues notify_finding when an issue exists or would open; scoped to the owner', async () => {
  const jobs: Job[] = [];
  const queue: JobQueue = { async enqueue(j) { jobs.push(j); } };
  const app = testApp(db, { writes: { queue } as never });
  const alice = await seedUser(db, users);
  const bob = await seedUser(db, users);
  const pid = await seedProject(db, alice.userId);
  const withIssue = await seedFinding(pid, { github_issue_number: 7 });
  const handled = await seedFinding(pid, { verdict: 'likely_handled' });
  try {
    const first = await apiCall(app, alice, 'PATCH', `/projects/${pid}/findings/${withIssue}`, { status: 'fixed' });
    assert.equal(first.statusCode, 200, first.body);
    assert.deepEqual(jobs, [{ type: 'notify_finding', projectId: pid, findingId: withIssue }]);
    assert.equal((await apiCall(app, alice, 'PATCH', `/projects/${pid}/findings/${handled}`, { status: 'ignored' })).statusCode, 200);
    assert.equal(jobs.length, 1, 'no issue and nothing to open: no job');
    assert.equal((await apiCall(app, bob, 'PATCH', `/projects/${pid}/findings/${withIssue}`, { status: 'open' })).statusCode, 404);
    assert.equal(jobs.length, 1);
    await db.updateTable('projects').set({ github_issues_enabled: false }).where('id', '=', pid).execute();
    await apiCall(app, alice, 'PATCH', `/projects/${pid}/findings/${withIssue}`, { status: 'open' });
    assert.equal(jobs.length, 1, 'issues off: no job');
  } finally {
    await app.close();
  }
});

test('PATCH project toggles githubIssuesEnabled and returns it', async () => {
  const app = testApp(db);
  const alice = await seedUser(db, users);
  const pid = await seedProject(db, alice.userId);
  try {
    const before = await apiCall(app, alice, 'GET', `/projects/${pid}`);
    assert.equal(before.json().githubIssuesEnabled, true);
    const res = await apiCall(app, alice, 'PATCH', `/projects/${pid}`, { githubIssuesEnabled: false });
    assert.equal(res.statusCode, 200);
    assert.equal(res.json().githubIssuesEnabled, false);
  } finally {
    await app.close();
  }
});
