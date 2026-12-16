import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { createDb } from '../src/db/client.js';
import { seedProject, seedUser, testApp, type SeededUser } from './helpers/api.js';

const { db, destroy } = createDb('postgresql://postgres:postgres@127.0.0.1:54322/postgres');
const users: string[] = [];
const app = testApp(db);
after(async () => {
  await app.close();
  if (users.length) await db.deleteFrom('users').where('id', 'in', users).execute();
  await destroy();
});

const del = (u: SeededUser | null) => app.inject({ method: 'DELETE', url: '/me', headers: u ? u.headers : {} });

/** A user with one project and a row in every table under it. */
async function seedEverything(): Promise<{ user: SeededUser; projectId: string }> {
  const user = await seedUser(db, users);
  const projectId = await seedProject(db, user.userId, { slack: 'https://hooks.slack.com/services/T0/B0/x' });
  const f = await db
    .insertInto('findings')
    .values({ project_id: projectId, route_pattern: '/a', method: 'GET', attack_class: 'sqli', event_count: 1, first_seen: new Date(), last_seen: new Date() })
    .returning('id')
    .executeTakeFirstOrThrow();
  await db
    .insertInto('attack_events')
    .values({ project_id: projectId, finding_id: f.id, request_id: `ray-${randomUUID()}`, occurred_at: new Date(), action: 'block', source: 'firewallCustom', attack_class: 'sqli', path: '/a' })
    .execute();
  await db.insertInto('scans').values({ project_id: projectId, trigger: 'schedule', status: 'succeeded' }).execute();
  await db.insertInto('dependency_findings').values({ project_id: projectId, vuln_id: 'CVE-2025-43864', first_seen: new Date(), last_seen: new Date(), event_count: 1 }).execute();
  return { user, projectId };
}

async function counts(userId: string, projectId: string) {
  const n = async (table: 'findings' | 'attack_events' | 'scans' | 'dependency_findings') =>
    Number((await db.selectFrom(table).select((eb) => eb.fn.countAll().as('n')).where('project_id', '=', projectId).executeTakeFirstOrThrow()).n);
  return {
    users: (await db.selectFrom('users').select('id').where('id', '=', userId).execute()).length,
    installations: (await db.selectFrom('github_installations').select('installation_id').where('user_id', '=', userId).execute()).length,
    projects: (await db.selectFrom('projects').select('id').where('id', '=', projectId).execute()).length,
    findings: await n('findings'),
    events: await n('attack_events'),
    scans: await n('scans'),
    dependencyFindings: await n('dependency_findings'),
  };
}

const NONE = { users: 0, installations: 0, projects: 0, findings: 0, events: 0, scans: 0, dependencyFindings: 0 };
const ONE = { users: 1, installations: 1, projects: 1, findings: 1, events: 1, scans: 1, dependencyFindings: 1 };

test('SECURITY: DELETE /me removes the account and everything under it, and only that account', async () => {
  const alice = await seedEverything();
  const bob = await seedEverything();
  assert.deepEqual(await counts(alice.user.userId, alice.projectId), ONE);

  const res = await del(alice.user);
  assert.equal(res.statusCode, 204);
  assert.equal(res.body, '');
  assert.deepEqual(await counts(alice.user.userId, alice.projectId), NONE, 'token ciphertext, events, findings, scans: all gone');
  assert.deepEqual(await counts(bob.user.userId, bob.projectId), ONE, "another user's data is untouched");
});

test('DELETE /me is safe to retry: 204 again, and no row is left behind', async () => {
  const { user } = await seedEverything();
  assert.equal((await del(user)).statusCode, 204);
  assert.equal((await del(user)).statusCode, 204, 'the auth hook re-creates an empty row; it is deleted again');
  assert.equal((await db.selectFrom('users').select('id').where('clerk_user_id', '=', user.clerkId).execute()).length, 0);
});

test('SECURITY: DELETE /me needs a session, and ignores any id in the request', async () => {
  const { user, projectId } = await seedEverything();
  assert.equal((await del(null)).statusCode, 401);
  const other = await seedUser(db, users);
  const res = await app.inject({ method: 'DELETE', url: `/me?userId=${user.userId}`, headers: other.headers, payload: { userId: user.userId } });
  assert.equal(res.statusCode, 204);
  assert.deepEqual(await counts(user.userId, projectId), ONE, 'only the caller is deleted');
});
