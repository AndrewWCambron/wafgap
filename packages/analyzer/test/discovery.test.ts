import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  MAX_DISCOVERY_FILE_BYTES,
  discoverExpressRoutes,
  joinPaths,
  matchRoute,
  normalizeExpressPath,
  type SourceFile,
} from '../src/index.js';

const f = (path: string, content: string): SourceFile => ({ path, content });
const routesOf = (files: SourceFile[]) =>
  discoverExpressRoutes(files).routes.map((r) => `${r.method} ${r.pattern} ${r.file}:${r.line}`);
const kinds = (files: SourceFile[]) => discoverExpressRoutes(files).warnings.map((w) => w.kind);

// --- registrations ------------------------------------------------------------------------

test('finds app.METHOD routes with the line of the registration', () => {
  const app = f('app.js', `const express = require('express');
const app = express();
app.get('/health', (req, res) => res.send('ok'));
app.post(\`/api/search\`, handler);
app.all('/any', handler);
app.delete('/items/:id', auth, remove);
`);
  assert.deepEqual(routesOf([app]), [
    'GET /health app.js:3',
    'POST /api/search app.js:4',
    'ALL /any app.js:5',
    'DELETE /items/:id app.js:6',
  ]);
});

test('handles route() chains, method chains and path arrays', () => {
  const app = f('app.mjs', `import express from 'express';
const app = express();
app.route('/books')
  .get(list)
  .post(create);
app.get('/a', h).get('/b', h);
app.put(['/x', '/y'], h);
`);
  assert.deepEqual(routesOf([app]).sort(), [
    'GET /a app.mjs:6',
    'GET /b app.mjs:6',
    'GET /books app.mjs:4',
    'POST /books app.mjs:5',
    'PUT /x app.mjs:7',
    'PUT /y app.mjs:7',
  ]);
});

test('app.get(name) with one argument is a settings read, not a route', () => {
  assert.deepEqual(routesOf([f('a.js', `const app = require('express')();\nconst env = app.get('env');`)]), []);
});

// --- mounting -----------------------------------------------------------------------------

test('resolves nested mounts in one file', () => {
  const app = f('app.js', `const express = require('express');
const app = express();
const api = express.Router();
const v1 = express.Router();
const users = express.Router();
users.get('/:id', show);
v1.use('/users', users);
api.use('/v1', v1);
app.use('/api', api);
`);
  assert.deepEqual(routesOf([app]), ['GET /api/v1/users/:id app.js:6']);
});

test('follows CommonJS mounts across files, including index resolution', () => {
  const files = [
    f('src/app.js', `const express = require('express');
const app = express();
app.use('/api', require('./routes'));
`),
    f('src/routes/index.js', `const { Router } = require('express');
const router = Router();
const users = require('./users');
router.use('/users', users);
module.exports = router;
`),
    f('src/routes/users.js', `const express = require('express');
const router = express.Router();
router.get('/', list);
router.post('/:id/avatar', upload);
module.exports = router;
`),
  ];
  assert.deepEqual(routesOf(files), ['GET /api/users src/routes/users.js:3', 'POST /api/users/:id/avatar src/routes/users.js:4']);
});

test('follows ESM and TypeScript mounts (default and named exports, .js specifiers)', () => {
  const files = [
    f('src/server.ts', `import express, { type Express } from 'express';
import users from './users.js';
import { adminRouter } from './admin';
const app: Express = express();
app.use('/users', users);
app.use('/admin', requireAdmin, adminRouter);
`),
    f('src/users.ts', `import { Router, type Request, type Response } from 'express';
const router = Router();
router.get('/:id', (req: Request<{ id: string }>, res: Response) => { res.json({}); });
export default router;
`),
    f('src/admin.ts', `import { Router } from 'express';
export const adminRouter = Router();
adminRouter.delete('/cache', clear);
`),
  ];
  assert.deepEqual(routesOf(files).sort(), ['DELETE /admin/cache src/admin.ts:3', 'GET /users/:id src/users.ts:3']);
});

test('a router mounted twice yields both routes; a mount cycle terminates', () => {
  const app = f('app.js', `const express = require('express');
const app = express();
const r = express.Router();
const loop = express.Router();
r.get('/ping', h);
app.use('/v1', r);
app.use('/v2', r);
r.use('/loop', loop);
loop.use('/back', r);
`);
  const routes = routesOf([app]);
  assert.ok(routes.includes('GET /v1/ping app.js:5'));
  assert.ok(routes.includes('GET /v2/ping app.js:5'));
  assert.ok(routes.length < 40);
});

// --- path normalization ---------------------------------------------------------------------

test('normalizes Express 4 and 5 patterns so matchRoute understands them', () => {
  const app = f('app.js', `const app = require('express')();
app.get('/files/*splat', a);
app.get('/docs/{*rest}', b);
app.get('/users{/:id}', c);
app.get('/posts/:id?', d);
app.get('/n/:num(\\\\d+)', e);
`);
  const { routes } = discoverExpressRoutes([app]);
  // Express 5: '{*rest}' is an optional wildcard, so '/docs' itself matches too.
  assert.deepEqual(routes.map((r) => r.pattern).sort(), ['/docs', '/docs/*', '/files/*', '/n/:num', '/posts', '/posts/:id', '/users', '/users/:id']);
  assert.equal(matchRoute('/files/a/b.txt', 'GET', routes)?.line, 2);
  assert.equal(matchRoute('/users/42', 'GET', routes)?.pattern, '/users/:id');
  assert.equal(matchRoute('/users', 'GET', routes)?.pattern, '/users');
  assert.equal(matchRoute('/n/7', 'GET', routes)?.pattern, '/n/:num');
});

test('joinPaths and normalizeExpressPath edge cases', () => {
  assert.equal(joinPaths('/api', '/'), '/api');
  assert.equal(joinPaths('', ''), '/');
  assert.equal(joinPaths('/api/', '/users/'), '/api/users');
  assert.deepEqual(normalizeExpressPath('/[discussion|page]/:slug'), { ok: false, reason: 'regex_path' });
  assert.deepEqual(normalizeExpressPath('/a{/:b}{/:c}{/:d}{/:e}'), { ok: false, reason: 'too_many_variants' });
});

// --- warnings -------------------------------------------------------------------------------

test('warns about dynamic and regex paths, unresolved imports and unmounted routers', () => {
  const files = [
    f('app.js', `const express = require('express');
const app = express();
app.get(PREFIX + '/x', h);
app.get(/^\\/re/, h);
app.use('/missing', require('./nope'));
const lonely = express.Router();
lonely.get('/alone', h);
`),
  ];
  const r = discoverExpressRoutes(files);
  assert.deepEqual(r.warnings.map((w) => w.kind).sort(), ['dynamic_path', 'regex_path', 'unmounted_router', 'unresolved_import']);
  assert.deepEqual(r.routes.map((x) => x.pattern), ['/alone']);
});

test('a parse error in one file does not stop the others', () => {
  const files = [
    f('broken.js', 'const = = ;;; function ('),
    f('ok.js', `const app = require('express')();\napp.get('/ok', h);`),
  ];
  const r = discoverExpressRoutes(files);
  assert.deepEqual(r.routes.map((x) => x.pattern), ['/ok']);
  assert.ok(r.warnings.some((w) => w.kind === 'parse_error' && w.file === 'broken.js'));
});

// --- false positives ------------------------------------------------------------------------

test('does not treat Map.get, axios.get or cache.get as routes', () => {
  const file = f('client.js', `const axios = require('axios');
const cache = new Map();
cache.get('/x');
axios.get('/api/users', { params });
const cfg = config.get('/settings', fallback);
`);
  assert.deepEqual(routesOf([file]), []);
});

test('falls back to app/router-named receivers (registration functions), with a warning', () => {
  const file = f('routes.js', `module.exports = function register(app, adminRouter) {
  app.get('/status', status);
  adminRouter.post('/reindex', reindex);
};
`);
  const r = discoverExpressRoutes([file]);
  assert.deepEqual(r.routes.map((x) => `${x.method} ${x.pattern}`), ['GET /status', 'POST /reindex']);
  assert.deepEqual(r.warnings.map((w) => w.kind), ['untracked_receiver', 'untracked_receiver']);
});

// --- security: repo code is untrusted -------------------------------------------------------

test('SECURITY: code is parsed, never executed', () => {
  const file = f('evil.js', `process.exit(1);
throw new Error('executed!');
const app = require('express')();
app.get('/still-found', h);
`);
  assert.deepEqual(routesOf([file]), ['GET /still-found evil.js:4']);
});

test('SECURITY: oversized files, node_modules and declaration files are skipped', () => {
  const big = `const app = require('express')();\napp.get('/big', h);\n` + '//'.padEnd(MAX_DISCOVERY_FILE_BYTES, 'x');
  const r = discoverExpressRoutes([
    f('big.js', big),
    f('node_modules/express/lib/router.js', `const app = require('express')();\napp.get('/vendored', h);`),
    f('types.d.ts', `declare const x: string;`),
    f('README.md', `app.get('/doc', h)`),
  ]);
  assert.deepEqual(r.routes, []);
  assert.deepEqual(r.warnings.map((w) => w.kind), ['skipped_file']);
});

test('SECURITY: pathological nesting is reported, not a crash', () => {
  const deep = `const app = require('express')();\nconst x = ${'['.repeat(10_000)}${']'.repeat(10_000)};\napp.get('/after', h);`;
  const r = discoverExpressRoutes([f('deep.js', deep), f('fine.js', `const app = require('express')();\napp.get('/fine', h);`)]);
  assert.ok(r.routes.some((x) => x.pattern === '/fine'));
  // Either the parser copes (and finds /after) or it's reported as a parse error.
  assert.ok(r.routes.some((x) => x.pattern === '/after') || r.warnings.some((w) => w.kind === 'parse_error' && w.file === 'deep.js'));
});
