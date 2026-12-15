/** API Lambda entry point (API Gateway HTTP API). Init runs once per instance. */
import { withSecrets } from '../aws/secrets.js';
import { buildApiDeps } from '../deps.js';
import { buildApp } from './app.js';
import { lambdaHandler } from './lambdaHandler.js';

const app = buildApp(buildApiDeps(await withSecrets(process.env)));
export const handler = lambdaHandler(app);
await app.ready();
