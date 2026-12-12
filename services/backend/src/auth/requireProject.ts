import type { Database } from '../db/client.js';
import { PROJECT_COLUMNS, toProject, type Project } from '../db/projects.js';
import { NotFoundError } from '../errors.js';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * THE way route handlers load a project (CLAUDE.md rule 2, THREAT_MODEL T3): by id AND owner.
 * A malformed id, a missing project and another user's project are the same 404.
 * Never returns the credential columns.
 */
export async function requireProject(db: Database, userId: string, projectId: string): Promise<Project> {
  if (!UUID.test(projectId)) throw new NotFoundError('project not found');
  const row = await db
    .selectFrom('projects')
    .select(PROJECT_COLUMNS)
    .where('id', '=', projectId)
    .where('user_id', '=', userId)
    .executeTakeFirst();
  if (!row) throw new NotFoundError('project not found');
  return toProject(row);
}
