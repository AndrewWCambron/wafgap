import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { createDb } from '../src/db/client.js';
import { listEmailDigestUsers } from '../src/db/emailDigest.js';
import { clean, digestEmail, escapeHtml, isQuietEmail, type DigestEmail, type EmailProject } from '../src/email/digest.js';
import { createSesSender } from '../src/email/ses.js';
import { unsubscribeToken, verifyUnsubscribeToken } from '../src/email/token.js';
import { queueDigests } from '../src/jobs/digest.js';
import { digestEmailJob, unsubscribeLinks, type EmailDigestDeps } from '../src/jobs/emailDigest.js';
import type { Job } from '../src/jobs/queue.js';
import { lastFullWeek, type DigestStats } from '../src/notify/digest.js';
import { createJobRunner, type WorkerDeps } from '../src/worker/runner.js';
import { seedProject, seedUser } from './helpers/api.js';

const { db, destroy } = createDb('postgresql://postgres:postgres@127.0.0.1:54322/postgres');
const users: string[] = [];
after(async () => {
  if (users.length) await db.deleteFrom('users').where('id', 'in', users).execute();
  await destroy();
});

// Monday 2033-01-10, 14:00 UTC: the email covers 2033-01-03 .. 2033-01-09 (no other test uses it).
const NOW = new Date('2033-01-10T14:00:00Z');
const WEEK = '2033-01-03';
const IN_WEEK = new Date('2033-01-05T10:00:00Z');
const SECRET = 's'.repeat(40);
const ADDRESS = 'person@example.com';
const LINKS = { appUrl: 'https://app.wafgap.com', apiUrl: 'https://api.wafgap.com', unsubscribeSecret: SECRET };
const PID = '22222222-2222-4222-8222-222222222222';

const STATS: DigestStats = {
  blockedRequests: 1234,
  newFindings: { likely_exposed: 2, pending: 1 },
  statusTotals: { open: 3 },
  analysesRun: 4,
  failedPolls: 0,
  exposedOpen: 7,
  topExposed: [
    { method: 'GET', routePattern: '/api/search', attackClass: 'sqli', eventCount: 30, githubIssueNumber: null },
    { method: 'POST', routePattern: '/api/<img src=x onerror=alert(1)>', attackClass: 'xss', eventCount: 1, githubIssueNumber: null },
  ],
};
const QUIET: DigestStats = { blockedRequests: 0, newFindings: {}, statusTotals: { fixed: 1 }, analysesRun: 0, failedPolls: 0, exposedOpen: 0, topExposed: [] };

// ---------------------------------------------------------------------------------------------
// Unsubscribe tokens

test('SECURITY: unsubscribe tokens are bound to the user and the secret, and checked strictly', () => {
  const u = randomUUID();
  const t = unsubscribeToken(SECRET, u);
  assert.match(t, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(verifyUnsubscribeToken(SECRET, u, t), true);
  assert.equal(verifyUnsubscribeToken(SECRET, randomUUID(), t), false, 'another user');
  assert.equal(verifyUnsubscribeToken('x'.repeat(40), u, t), false, 'another secret');
  assert.equal(verifyUnsubscribeToken(SECRET, u, `${t.slice(0, -1)}${t.endsWith('A') ? 'B' : 'A'}`), false, 'tampered');
  for (const bad of ['', 'short', `${t}=`, t.toUpperCase() === t ? `${t}x` : `${t.slice(0, 42)}!`]) assert.equal(verifyUnsubscribeToken(SECRET, u, bad), false, bad);
});

// ---------------------------------------------------------------------------------------------
// Rendering

const render = (projects: EmailProject[]) => digestEmail(projects, lastFullWeek(NOW), unsubscribeLinks(PID, LINKS));

test('email: counts, the exposed list, links, quiet projects, one-click headers', () => {
  const e = render([
    { id: PID, name: 'Shop', stats: STATS },
    { id: '33333333-3333-4333-8333-333333333333', name: 'Blog', stats: QUIET },
  ]);
  assert.equal(e.subject, 'WAFGap weekly digest: 7 endpoints likely exposed');
  assert.match(e.text, /week of 2033-01-03 to 2033-01-09 \(UTC\)/);
  assert.match(e.text, /== Shop ==\nBlocked requests: 1,234\nNew findings: 3\nOpen and likely exposed: 7/);
  assert.match(e.text, /1\. GET \/api\/search \(SQL injection, 30 blocked requests\)/);
  assert.match(e.text, /\.\.\.and 5 more\./);
  assert.match(e.text, /1 other project had no activity\./);
  assert.ok(!e.text.includes('Blog'), 'quiet projects are only counted');
  assert.match(e.text, new RegExp(`Open: https://app\\.wafgap\\.com/projects/${PID}`));
  const t = unsubscribeToken(SECRET, PID);
  assert.ok(e.text.includes(`Unsubscribe: https://app.wafgap.com/unsubscribe?u=${PID}&t=${t}`));
  assert.deepEqual(e.headers, [
    { Name: 'List-Unsubscribe', Value: `<https://api.wafgap.com/email/unsubscribe?u=${PID}&t=${t}>` },
    { Name: 'List-Unsubscribe-Post', Value: 'List-Unsubscribe=One-Click' },
  ]);
  assert.match(e.subject, /^[\x20-\x7e]+$/, 'ASCII subject');
  assert.equal(render([{ id: PID, name: 'Shop', stats: { ...STATS, exposedOpen: 1, topExposed: STATS.topExposed.slice(0, 1) } }]).subject, 'WAFGap weekly digest: 1 endpoint likely exposed');
});

test('SECURITY: project names and route patterns are escaped in HTML and flattened in text', () => {
  const e = render([{ id: PID, name: 'A <b>"bold"</b>\nBcc: x@evil.example', stats: STATS }]);
  assert.ok(!e.html.includes('<img'), 'no injected tag');
  assert.ok(!e.html.includes('<b>'), 'no injected tag from the name');
  assert.ok(e.html.includes('&lt;img src=x onerror=alert(1)&gt;'));
  assert.ok(e.html.includes('A &lt;b&gt;&quot;bold&quot;&lt;/b&gt; Bcc: x@evil.example'));
  assert.ok(!/\nBcc:/.test(e.text), 'no line break from user text');
  assert.equal(clean('a\u202eb\u0000c\r\nd'), 'a b c d');
  assert.equal(clean('x'.repeat(300)).length, 200);
  assert.equal(escapeHtml(`<a href="x" onclick='y'>&`), '&lt;a href=&quot;x&quot; onclick=&#39;y&#39;&gt;&amp;');
  // Every href is one of ours.
  const hrefs = [...e.html.matchAll(/href="([^"]*)"/g)].map((m) => m[1]!.replace(/&amp;/g, '&'));
  assert.ok(hrefs.length >= 3);
  assert.ok(hrefs.every((h) => h.startsWith('https://app.wafgap.com/')), hrefs.join(' '));
});

test('quiet: no email when no project had activity', () => {
  assert.equal(isQuietEmail([{ id: PID, name: 'a', stats: QUIET }]), true);
  assert.equal(isQuietEmail([{ id: PID, name: 'a', stats: QUIET }, { id: PID, name: 'b', stats: STATS }]), false);
});

// ---------------------------------------------------------------------------------------------
// SES sender

test('SES: the request carries the configuration set and headers; permanent refusals do not throw', async () => {
  const sent: unknown[] = [];
  const ok = createSesSender({ from: 'WAFGap <digest@wafgap.com>', configurationSet: 'wafgap', client: { send: async (cmd: { input: unknown }) => void sent.push(cmd.input) } as never });
  const email: DigestEmail = { subject: 's', text: 't', html: 'h', headers: [{ Name: 'List-Unsubscribe', Value: '<https://x>' }] };
  assert.deepEqual(await ok(ADDRESS, email), { ok: true });
  assert.deepEqual(sent[0], {
    FromEmailAddress: 'WAFGap <digest@wafgap.com>',
    Destination: { ToAddresses: [ADDRESS] },
    ConfigurationSetName: 'wafgap',
    Content: { Simple: { Subject: { Data: 's', Charset: 'UTF-8' }, Body: { Text: { Data: 't', Charset: 'UTF-8' }, Html: { Data: 'h', Charset: 'UTF-8' } }, Headers: email.headers } },
  });
  const failing = (name: string) => createSesSender({ from: 'WAFGap <digest@wafgap.com>', configurationSet: 'wafgap', client: { send: async () => { const e = new Error(`bad address ${ADDRESS}`); e.name = name; throw e; } } as never });
  assert.deepEqual(await failing('MessageRejected')(ADDRESS, email), { ok: false, reason: 'MessageRejected' });
  await assert.rejects(failing('TooManyRequestsException')(ADDRESS, email), (err: Error) => {
    assert.equal(err.message, 'SES send failed: TooManyRequestsException');
    assert.ok(!err.message.includes(ADDRESS), 'the address is not in the error');
    return true;
  });
});

// ---------------------------------------------------------------------------------------------
// Job

async function setup(opts: { events?: number } = {}) {
  const u = await seedUser(db, users);
  const projectId = await seedProject(db, u.userId);
  for (let i = 0; i < (opts.events ?? 3); i++) {
    await db
      .insertInto('attack_events')
      .values({ project_id: projectId, request_id: `ray-${randomUUID()}`, occurred_at: IN_WEEK, action: 'block', source: 'firewallCustom', attack_class: 'sqli', path: '/api/search' })
      .execute();
  }
  const sent: Array<{ to: string; email: DigestEmail }> = [];
  const lookups: string[] = [];
  const deps: EmailDigestDeps = {
    db,
    now: () => NOW,
    lookupEmail: async (clerkId) => {
      lookups.push(clerkId);
      return clerkId === u.clerkId ? ADDRESS : null;
    },
    send: async (to, email) => {
      sent.push({ to, email });
      return { ok: true };
    },
    ...LINKS,
  };
  const job = { type: 'digest_email' as const, userId: u.userId, weekStart: WEEK };
  const lastWeek = async () =>
    (await db.selectFrom('users').select((eb) => eb.fn<string | null>('to_char', ['email_digest_last_week', eb.val('YYYY-MM-DD')]).as('w')).where('id', '=', u.userId).executeTakeFirstOrThrow()).w;
  return { u, projectId, sent, lookups, deps, job, lastWeek };
}

test('job: sends once per week to the Clerk address, with the user\'s projects', async () => {
  const s = await setup();
  assert.deepEqual(await digestEmailJob(s.job, s.deps), { outcome: 'sent' });
  assert.equal(s.sent.length, 1);
  assert.equal(s.sent[0]!.to, ADDRESS);
  assert.match(s.sent[0]!.email.text, /Blocked requests: 3/);
  assert.ok(s.sent[0]!.email.text.includes(`u=${s.u.userId}`), 'unsubscribe link for this user');
  assert.equal(await s.lastWeek(), WEEK);
  assert.deepEqual(await digestEmailJob(s.job, s.deps), { outcome: 'already_sent' });
  assert.equal(s.sent.length, 1, 'a replay does not send again');
});

test('job: concurrent duplicates send once (advisory lock)', async () => {
  const s = await setup();
  const outcomes = await Promise.all([digestEmailJob(s.job, s.deps), digestEmailJob(s.job, s.deps)]);
  assert.deepEqual(outcomes.map((o) => o.outcome).sort(), ['already_sent', 'sent']);
  assert.equal(s.sent.length, 1);
});

test('job: a failed send rolls back, so the retry sends', async () => {
  const s = await setup();
  const failing = { ...s.deps, send: async () => { throw new Error('SES send failed: InternalServiceErrorException'); } };
  await assert.rejects(digestEmailJob(s.job, failing));
  assert.equal(await s.lastWeek(), null, 'week not recorded');
  assert.deepEqual(await digestEmailJob(s.job, s.deps), { outcome: 'sent' });
});

test('job: rejected by SES, no address in Clerk, quiet week: recorded, nothing retried', async () => {
  const r = await setup();
  assert.deepEqual(await digestEmailJob(r.job, { ...r.deps, send: async () => ({ ok: false, reason: 'MessageRejected' }) }), { outcome: 'rejected', reason: 'MessageRejected' });
  assert.equal(await r.lastWeek(), WEEK);

  const n = await setup();
  assert.deepEqual(await digestEmailJob(n.job, { ...n.deps, lookupEmail: async () => null }), { outcome: 'no_email' });
  assert.equal(await n.lastWeek(), WEEK);
  assert.equal(n.sent.length, 0);

  const q = await setup({ events: 0 });
  assert.deepEqual(await digestEmailJob(q.job, q.deps), { outcome: 'quiet' });
  assert.equal(q.lookups.length, 0, 'Clerk is not called for a quiet week');
  assert.equal(await q.lastWeek(), WEEK);
});

test('job: stale week, unsubscribed, deleted user, no projects: nothing sent', async () => {
  const s = await setup();
  assert.deepEqual(await digestEmailJob({ ...s.job, weekStart: '2032-12-27' }, s.deps), { outcome: 'stale_week' });
  await db.updateTable('users').set({ email_digest_enabled: false }).where('id', '=', s.u.userId).execute();
  assert.deepEqual(await digestEmailJob(s.job, s.deps), { outcome: 'disabled' });
  await db.deleteFrom('projects').where('id', '=', s.projectId).execute();
  await db.updateTable('users').set({ email_digest_enabled: true }).where('id', '=', s.u.userId).execute();
  assert.deepEqual(await digestEmailJob(s.job, s.deps), { outcome: 'no_projects' });
  assert.deepEqual(await digestEmailJob({ ...s.job, userId: randomUUID() }, s.deps), { outcome: 'gone' });
  assert.equal(s.sent.length, 0);
});

test('fan-out: digest queues digest_email for users with the email on and a project, only when email is configured', async () => {
  const on = await setup();
  const off = await setup();
  await db.updateTable('users').set({ email_digest_enabled: false }).where('id', '=', off.u.userId).execute();
  const noProjects = await seedUser(db, users);
  const ids = await listEmailDigestUsers(db);
  assert.ok(ids.includes(on.u.userId));
  assert.ok(!ids.includes(off.u.userId) && !ids.includes(noProjects.userId));

  const jobs: Job[] = [];
  const queue = { async enqueue(j: Job) { jobs.push(j); } };
  await queueDigests({ db, queue, now: () => NOW, issues: false, email: true });
  assert.deepEqual(jobs.find((j) => j.type === 'digest_email' && j.userId === on.u.userId), { type: 'digest_email', userId: on.u.userId, weekStart: WEEK });
  assert.ok(!jobs.some((j) => j.type === 'digest_project'), 'issues off: no digest_project');
  jobs.length = 0;
  await queueDigests({ db, queue, now: () => NOW, issues: false, email: false });
  assert.equal(jobs.length, 0);
});

test('SECURITY: the runner logs outcomes, never the address', async () => {
  const s = await setup();
  const logs: string[] = [];
  const run = createJobRunner({
    db,
    now: () => NOW,
    log: (m: string, meta?: Record<string, unknown>) => logs.push(JSON.stringify({ m, ...meta })),
    email: { lookupEmail: s.deps.lookupEmail, send: s.deps.send, ...LINKS },
  } as unknown as WorkerDeps);
  await run(s.job);
  assert.equal(s.sent.length, 1);
  assert.ok(logs.some((l) => l.includes('"outcome":"sent"')));
  assert.ok(!logs.join('\n').includes(ADDRESS));
  assert.ok(!logs.join('\n').includes(unsubscribeToken(SECRET, s.u.userId)), 'nor the unsubscribe token');
});
