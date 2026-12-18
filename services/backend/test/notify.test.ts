import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { createDb } from '../src/db/client.js';
import { findingsToNotify } from '../src/db/notify.js';
import { createSlackPoster, slackEscape, slackMessage, SlackError, type SlackMessage, type SlackPostResult } from '../src/notify/slack.js';
import type { GitHubIssue, InstallationRepo } from '../src/github/client.js';
import { isOurIssue, notifyFinding, wantedIssue, type IssueGitHub } from '../src/jobs/notifyFinding.js';
import type { Job, JobQueue } from '../src/jobs/queue.js';
import { codeBlock, hasMarker, issueBody, issueMarker, issueTitle, MAX_ISSUE_BODY, type IssueFinding } from '../src/notify/issue.js';
import { seedProject, seedUser, TEST_CIPHER, testApp, type SeededUser } from './helpers/api.js';
import { decryptingSlackWebhookSource } from '../src/crypto/index.js';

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

const ISSUES = { issues: true, slack: false };
const WEBHOOK = 'https://hooks.slack.com/services/T000/B000/SECRETPART';

async function setup(opts: Parameters<typeof fakeGitHub>[0] & { slack?: boolean; slackStatus?: number; noGitHub?: boolean } = {}) {
  const user = await seedUser(db, users);
  const projectId = await seedProject(db, user.userId, opts.slack ? { slack: WEBHOOK } : {});
  const fake = fakeGitHub(opts);
  const posts: Array<{ url: string; message: SlackMessage }> = [];
  const postSlack = async (url: string, message: SlackMessage): Promise<SlackPostResult> => {
    posts.push({ url, message });
    return opts.slackStatus ? { ok: false, status: opts.slackStatus } : { ok: true };
  };
  const full = (findingId: string, pid = projectId) =>
    notifyFinding(
      { type: 'notify_finding', projectId: pid, findingId },
      { db, github: opts.noGitHub ? null : fake.gh, postSlack, getSlackWebhook: decryptingSlackWebhookSource(TEST_CIPHER), now: () => NOW, appUrl: 'https://app.wafgap.com' },
    );
  const run = async (findingId: string, pid = projectId) => (await full(findingId, pid)).issue;
  const row = (id: string) => db.selectFrom('findings').select(['github_issue_number', 'notified_at']).where('id', '=', id).executeTakeFirstOrThrow();
  const slackAt = async (id: string) => (await db.selectFrom('findings').select('slack_notified_at').where('id', '=', id).executeTakeFirstOrThrow()).slack_notified_at;
  return { user, projectId, ...fake, run, full, row, posts, slackAt };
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
  assert.deepEqual(await findingsToNotify(db, s.projectId, NOW, ISSUES), []);
  assert.deepEqual(await findingsToNotify(db, s.projectId, new Date(NOW.getTime() + 25 * 3600 * 1000), ISSUES), [fid]);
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
  assert.deepEqual(await findingsToNotify(db, s.projectId, NOW, ISSUES), [exposed]);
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

// ---------------------------------------------------------------------------------------------
// Slack (M6 PR 2)

test('slackEscape: & < > only, so no control sequences survive', () => {
  assert.equal(slackEscape('<!channel> <@U1> <https://evil|x> a&b'), '&lt;!channel&gt; &lt;@U1&gt; &lt;https://evil|x&gt; a&amp;b');
});

test('SECURITY: slackMessage escapes the route; links only from validated parts; no LLM text', () => {
  const m = slackMessage(
    { ...finding({ routePattern: '/x/<!channel>/<@U123>/<https://evil.example|click>/`tick`/‮abc', reasoning: 'SECRET REASONING' }) },
    { appUrl: 'https://app.wafgap.com', issueUrl: 'https://github.com/me/app/issues/3' },
  );
  for (const bad of ['<!channel>', '<@U123>', '<https://evil', '‮', 'SECRET REASONING', '`tick`']) assert.ok(!m.text.includes(bad), bad);
  assert.ok(m.text.includes('&lt;!channel&gt;'));
  // The only <...> sequences are our two links.
  assert.deepEqual(m.text.match(/<[^>]*>/g), [
    '<https://app.wafgap.com/projects/22222222-2222-4222-8222-222222222222/findings/11111111-1111-4111-8111-111111111111|Open in WAFGap>',
    '<https://github.com/me/app/issues/3|GitHub issue>',
  ]);
  assert.match(m.text, /`GET \/x\/.*` looks exposed to SQL injection \(confidence: high\)\./);
  assert.match(m.text, /3 blocked requests/);
  assert.equal(m.unfurl_links, false);
  assert.equal(m.unfurl_media, false);
  const plain = slackMessage(finding({ method: 'g<e>t', eventCount: 1 }), { appUrl: null, issueUrl: null });
  assert.ok(!/<|>/.test(plain.text.replace(/&lt;|&gt;/g, '')));
  assert.match(plain.text, /`ANY \/api\/search`/);
  assert.match(plain.text, /1 blocked request so/);
});

test('SECURITY: the Slack poster never puts the webhook URL in errors; only 429/5xx retried; no redirects', async () => {
  const calls: Array<{ url: string; init: RequestInit }> = [];
  const respond = (statuses: number[]) => {
    calls.length = 0;
    return createSlackPoster({
      fetch: (async (url: string, init: RequestInit) => {
        calls.push({ url, init });
        return new Response('x', { status: statuses[Math.min(calls.length - 1, statuses.length - 1)]! });
      }) as typeof fetch,
      retry: { sleep: async () => {}, maxAttempts: 3 },
    });
  };
  const msg = slackMessage(finding(), { appUrl: null, issueUrl: null });
  assert.deepEqual(await respond([200])(WEBHOOK, msg), { ok: true });
  assert.equal(calls[0]!.init.redirect, 'error');
  assert.equal(calls[0]!.init.method, 'POST');
  assert.deepEqual(JSON.parse(String(calls[0]!.init.body)), msg);

  assert.deepEqual(await respond([404])(WEBHOOK, msg), { ok: false, status: 404 });
  assert.equal(calls.length, 1, '4xx is not retried');

  const err = await respond([503]).call(null, WEBHOOK, msg).catch((e: unknown) => e);
  assert.ok(err instanceof SlackError);
  assert.equal(calls.length, 3, '5xx retried');
  assert.ok(!String(err.message).includes('hooks.slack.com') && !String(err.stack).includes('SECRETPART'));

  const net = await createSlackPoster({ fetch: (async () => { throw new TypeError(`fetch failed ${WEBHOOK}`); }) as never, retry: { sleep: async () => {}, maxAttempts: 2 } })(WEBHOOK, msg).catch((e: unknown) => e);
  assert.ok(net instanceof SlackError && !JSON.stringify({ m: net.message, s: net.stack }).includes('SECRETPART'));

  calls.length = 0;
  const bad = await respond([200])('https://evil.example/hook', msg).catch((e: unknown) => e);
  assert.ok(bad instanceof SlackError && bad.kind === 'invalid_url');
  assert.equal(calls.length, 0, 'a non-Slack URL is never fetched');
});

test('Slack: one post per exposure; re-armed when no longer exposed; posts again on re-exposure', async () => {
  const s = await setup({ slack: true });
  const fid = await seedFinding(s.projectId);
  const r1 = await s.full(fid);
  assert.deepEqual(r1, { issue: 'created', slack: 'posted' });
  assert.equal(s.posts.length, 1);
  assert.equal(s.posts[0]!.url, WEBHOOK);
  assert.ok(s.posts[0]!.message.text.includes('/issues/1|GitHub issue>'), 'links the issue just created');
  assert.equal((await s.slackAt(fid))?.getTime(), NOW.getTime());

  assert.equal((await s.full(fid)).slack, 'already_posted');
  assert.equal(s.posts.length, 1, 'a replay or re-analysis does not post again');

  await db.updateTable('findings').set({ status: 'fixed' }).where('id', '=', fid).execute();
  assert.equal((await s.full(fid)).slack, 'rearmed');
  assert.equal(await s.slackAt(fid), null);
  assert.equal(s.posts.length, 1, 'closing does not post');
  assert.equal((await s.full(fid)).slack, 'nothing');

  await db.updateTable('findings').set({ status: 'open' }).where('id', '=', fid).execute();
  assert.equal((await s.full(fid)).slack, 'posted');
  assert.equal(s.posts.length, 2);

  await db.updateTable('findings').set({ verdict: 'likely_handled' }).where('id', '=', fid).execute();
  assert.equal((await s.full(fid)).slack, 'rearmed');
});

test('Slack is independent of issues: public repo, issues off, GitHub not configured', async () => {
  const pub = await setup({ slack: true, private: false });
  const f1 = await seedFinding(pub.projectId);
  assert.deepEqual(await pub.full(f1), { issue: 'public_repo', slack: 'posted' });
  assert.ok(!pub.posts[0]!.message.text.includes('GitHub issue'));

  const off = await setup({ slack: true });
  await db.updateTable('projects').set({ github_issues_enabled: false }).where('id', '=', off.projectId).execute();
  const f2 = await seedFinding(off.projectId);
  assert.deepEqual(await off.full(f2), { issue: 'disabled', slack: 'posted' });
  assert.deepEqual(off.calls, []);

  const none = await setup({ slack: true, noGitHub: true });
  const f3 = await seedFinding(none.projectId);
  assert.deepEqual(await none.full(f3), { issue: 'github_off', slack: 'posted' });
});

test('Slack: no webhook → never posts; a rejected webhook is recorded, not retried, re-swept after a day', async () => {
  const s = await setup();
  const fid = await seedFinding(s.projectId);
  assert.equal((await s.full(fid)).slack, 'off');
  assert.equal(s.posts.length, 0);

  const r = await setup({ slack: true, slackStatus: 404 });
  await db.updateTable('projects').set({ github_issues_enabled: false }).where('id', '=', r.projectId).execute();
  const f = await seedFinding(r.projectId);
  assert.deepEqual(await r.full(f), { issue: 'disabled', slack: 'rejected', slackStatus: 404 });
  assert.equal(await r.slackAt(f), null);
  const slackOnly = { issues: false, slack: true };
  assert.deepEqual(await findingsToNotify(db, r.projectId, NOW, slackOnly), [], 'not every poll');
  assert.deepEqual(await findingsToNotify(db, r.projectId, new Date(NOW.getTime() + 25 * 3600 * 1000), slackOnly), [f]);
});

test('SECURITY: the webhook is decrypted for its own project; a moved or undecryptable one never posts', async () => {
  const a = await setup({ slack: true });
  const fa = await seedFinding(a.projectId);
  assert.deepEqual(await a.full(fa), { issue: 'created', slack: 'posted' });
  assert.equal(a.posts[0]!.url, WEBHOOK, 'decrypted right before the POST');

  // b's row holds a copy of a's ciphertext (DB tampering, a bad migration): bound to a, so refused.
  const b = await setup({ slack: true });
  const moved = await db.selectFrom('projects').select(['slack_webhook_ciphertext', 'slack_webhook_key_id']).where('id', '=', a.projectId).executeTakeFirstOrThrow();
  await db.updateTable('projects').set(moved).where('id', '=', b.projectId).execute();
  await db.updateTable('projects').set({ github_issues_enabled: false }).where('id', '=', b.projectId).execute();
  const fb = await seedFinding(b.projectId);
  const r = await b.full(fb);
  assert.deepEqual(r, { issue: 'disabled', slack: 'undecryptable' });
  assert.equal(b.posts.length, 0);
  assert.equal(await b.slackAt(fb), null, 'not marked posted');
  assert.ok(!JSON.stringify(r).includes('hooks.slack.com'));
  const slackOnly = { issues: false, slack: true };
  assert.deepEqual(await findingsToNotify(db, b.projectId, NOW, slackOnly), [], 'not retried on every poll');
});

test("SECURITY: Slack never posts for another project's finding", async () => {
  const a = await setup({ slack: true });
  const b = await setup({ slack: true });
  const fid = await seedFinding(b.projectId);
  assert.deepEqual(await a.full(fid, a.projectId), { issue: 'gone', slack: 'nothing' });
  assert.equal(a.posts.length, 0);
});

test('sweep with Slack only: exposed findings not yet posted; none when no channel is on', async () => {
  const s = await setup({ slack: true });
  const posted = await seedFinding(s.projectId, { slack_notified_at: NOW, github_issue_number: 4 });
  const notPosted = await seedFinding(s.projectId, { github_issue_number: 5 });
  assert.deepEqual(await findingsToNotify(db, s.projectId, NOW, { issues: false, slack: true }), [notPosted]);
  assert.deepEqual(await findingsToNotify(db, s.projectId, NOW, { issues: true, slack: false }), []);
  assert.deepEqual(await findingsToNotify(db, s.projectId, NOW, { issues: false, slack: false }), []);
  void posted;
});

test('PATCH finding status queues notify_finding with only Slack on', async () => {
  const jobs: Job[] = [];
  const queue: JobQueue = { async enqueue(j) { jobs.push(j); } };
  const app = testApp(db, { writes: { queue } as never });
  const alice = await seedUser(db, users);
  const pid = await seedProject(db, alice.userId, { slack: WEBHOOK });
  await db.updateTable('projects').set({ github_issues_enabled: false }).where('id', '=', pid).execute();
  const posted = await seedFinding(pid, { slack_notified_at: NOW });
  try {
    assert.equal((await apiCall(app, alice, 'PATCH', `/projects/${pid}/findings/${posted}`, { status: 'fixed' })).statusCode, 200);
    assert.deepEqual(jobs, [{ type: 'notify_finding', projectId: pid, findingId: posted }], 'so Slack re-arms');
  } finally {
    await app.close();
  }
});
