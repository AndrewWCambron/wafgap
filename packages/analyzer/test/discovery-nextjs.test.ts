import { test } from 'node:test';
import assert from 'node:assert/strict';
import { discoverNextRoutes, discoverRoutes, matchRoute, type SourceFile } from '../src/index.js';

const f = (path: string, content: string): SourceFile => ({ path, content });
const routesOf = (files: SourceFile[]) => discoverNextRoutes(files).routes.map((r) => `${r.method} ${r.pattern} ${r.file}:${r.line}`);
const patternsOf = (files: SourceFile[]) => [...new Set(discoverNextRoutes(files).routes.map((r) => r.pattern))];
const warningsOf = (files: SourceFile[]) => discoverNextRoutes(files).warnings.map((w) => `${w.kind} ${w.file}`);
const GET = 'export async function GET(req) { return Response.json({}); }\n';
const config = (dir = '', body = '{}') => f(`${dir}next.config.js`, `module.exports = ${body};\n`);

// --- App Router: exported methods -----------------------------------------------------------

test('App Router: every export form of an HTTP method becomes a route, at its line', () => {
  const route = f('app/api/items/route.ts', `import { handler, remove } from './impl';
export async function GET(req: Request) { return Response.json([]); }
export const POST = async (req: Request) => new Response(null, { status: 201 });
export { handler as PUT, remove as DELETE };
export { PATCH } from './patch';
export const dynamic = 'force-dynamic';
export default function notARoute() {}
`);
  assert.deepEqual(routesOf([config(), route]), [
    'GET /api/items app/api/items/route.ts:2',
    'HEAD /api/items app/api/items/route.ts:2',
    'POST /api/items app/api/items/route.ts:3',
    'DELETE /api/items app/api/items/route.ts:4',
    'PUT /api/items app/api/items/route.ts:4',
    'PATCH /api/items app/api/items/route.ts:5',
  ]);
});

test('App Router: GET implies HEAD only when HEAD is not exported', () => {
  const route = f('app/ping/route.js', `export function GET() {}
export function HEAD() {}
`);
  assert.deepEqual(routesOf([route]), ['GET /ping app/ping/route.js:1', 'HEAD /ping app/ping/route.js:2']);
  assert.deepEqual(routesOf([f('app/hook/route.ts', 'export function POST() {}\n')]), ['POST /hook app/hook/route.ts:1']);
});

test('App Router: routes are tagged nextjs; Express routes are tagged express', () => {
  const next = discoverNextRoutes([f('app/a/route.ts', GET)]).routes;
  assert.ok(next.length > 0 && next.every((r) => r.framework === 'nextjs'));
  const express = discoverRoutes([f('server.js', `const express = require('express');\nconst app = express();\napp.get('/x', h);\n`)]).routes;
  assert.deepEqual(express.map((r) => r.framework), ['express']);
});

test('App Router: warns on export *, and on a route file with no method exports', () => {
  assert.deepEqual(warningsOf([f('app/a/route.ts', "export * from './impl';\n")]), ['unsupported_route app/a/route.ts']);
  assert.deepEqual(warningsOf([f('app/b/route.ts', 'export const revalidate = 60;\n')]), ['unsupported_route app/b/route.ts']);
  assert.deepEqual(routesOf([f('app/c/route.ts', 'function GET() {}\n')]), [], 'a non-exported GET is not a route');
});

test('App Router: only route.{js,jsx,ts,tsx} files count, not pages or other modules', () => {
  const files = [
    f('app/page.tsx', 'export default function Page() { return null; }\n'),
    f('app/api/x/helpers.ts', GET),
    f('app/api/x/route.mjs', GET),
    f('app/api/x/route.d.ts', GET),
  ];
  assert.deepEqual(routesOf(files), []);
});

// --- App Router: folder names → patterns ------------------------------------------------------

test('App Router: dynamic, catch-all and optional catch-all segments', () => {
  const files = [
    f('app/users/[id]/route.ts', GET),
    f('app/files/[...path]/route.ts', GET),
    f('app/docs/[[...slug]]/route.ts', GET),
    f('app/shop/[category]/[item-id]/route.ts', GET),
  ];
  assert.deepEqual(patternsOf(files).sort(), ['/docs/*', '/files/:path/*', '/shop/:category/:p', '/users/:id']);
});

test('App Router: route groups and parallel-route slots are not part of the URL', () => {
  const files = [f('app/(marketing)/(v2)/api/signup/route.ts', GET), f('app/@modal/api/close/route.ts', GET)];
  assert.deepEqual(patternsOf(files).sort(), ['/api/close', '/api/signup']);
});

test('App Router: _private folders are skipped silently; %5F escapes a literal underscore', () => {
  const files = [f('app/_lib/route.ts', GET), f('app/api/_internal/x/route.ts', GET), f('app/%5Fnext-data/route.ts', GET)];
  assert.deepEqual(patternsOf(files), ['/_next-data']);
  assert.deepEqual(warningsOf(files), []);
});

test('App Router: intercepting routes and malformed segments are skipped with a warning', () => {
  const files = [
    f('app/feed/(..)photo/[id]/route.ts', GET),
    f('app/(.)x/route.ts', GET),
    f('app/a/[...rest]/b/route.ts', GET),
    f('app/a/x[y]/route.ts', GET),
  ];
  assert.deepEqual(routesOf(files), []);
  assert.equal(warningsOf(files).filter((w) => w.startsWith('unsupported_route')).length, 4);
});

// --- app roots, src/, basePath -----------------------------------------------------------

test('src/app is used, unless app/ or pages/ exists at the app root (as in Next.js)', () => {
  assert.deepEqual(patternsOf([config(), f('src/app/api/a/route.ts', GET)]), ['/api/a']);
  const both = [config(), f('app/api/root/route.ts', GET), f('src/app/api/ignored/route.ts', GET)];
  assert.deepEqual(patternsOf(both), ['/api/root']);
  const pagesAtRoot = [config(), f('pages/api/p.ts', 'export default function h() {}\n'), f('src/app/api/ignored/route.ts', GET)];
  assert.deepEqual(patternsOf(pagesAtRoot), ['/api/p']);
});

test('monorepo: each app root comes from its next.config, with its literal basePath', () => {
  const files = [
    config('apps/web/', "{ basePath: '/docs', reactStrictMode: true }"),
    f('apps/web/app/api/search/route.ts', GET),
    f('apps/admin/next.config.mjs', "const c = { basePath: `/admin` };\nexport default c;\n"),
    f('apps/admin/src/app/api/users/[id]/route.ts', GET),
  ];
  assert.deepEqual(patternsOf(files).sort(), ['/admin/api/users/:id', '/docs/api/search']);
});

test('under a known app root, only <root>/(src/)app and pages/api are routers', () => {
  const files = [config('apps/web/'), f('apps/web/lib/app/route.ts', GET), f('apps/web/components/pages/api/x.ts', 'export default 1;\n')];
  assert.deepEqual(routesOf(files), []);
});

test('the innermost next.config wins for nested apps', () => {
  const files = [config('', "{ basePath: '/outer' }"), config('apps/inner/', "{ basePath: '/inner' }"), f('apps/inner/app/x/route.ts', GET)];
  assert.deepEqual(patternsOf(files), ['/inner/x']);
});

test('a non-literal basePath is reported and ignored; pageExtensions is reported', () => {
  const files = [f('next.config.ts', 'export default { basePath: process.env.BASE, pageExtensions: ["page.tsx"] };\n'), f('app/x/route.ts', GET)];
  assert.deepEqual(patternsOf(files), ['/x']);
  assert.deepEqual(warningsOf(files), ['unsupported_config next.config.ts', 'unsupported_config next.config.ts']);
});

test('several literal basePath values (per environment) each prefix the routes', () => {
  const files = [f('next.config.js', "module.exports = process.env.X ? { basePath: '/a' } : { basePath: '/b' };\n"), f('app/x/route.js', GET)];
  assert.deepEqual(patternsOf(files).sort(), ['/a/x', '/b/x']);
});

test('without a next.config, the first app/ folder is the router', () => {
  assert.deepEqual(patternsOf([f('web/app/api/health/route.ts', GET)]), ['/api/health']);
  assert.deepEqual(patternsOf([f('web/src/app/api/health/route.ts', GET)]), ['/api/health']);
});

// --- Pages Router -----------------------------------------------------------------------------

test('Pages Router: pages/api default exports become ALL routes', () => {
  const files = [
    config(),
    f('pages/api/index.ts', 'export default function handler(req, res) {}\n'),
    f('pages/api/users/[id].ts', 'const h = (req, res) => {};\nexport default h;\n'),
    f('pages/api/files/[...path].js', 'module.exports = function (req, res) {};\n'),
    f('pages/api/docs/[[...slug]].tsx', 'function h() {}\nexport { h as default };\n'),
    f('pages/about.tsx', 'export default function About() { return null; }\n'),
  ];
  assert.deepEqual(routesOf(files), [
    'ALL /api/docs/* pages/api/docs/[[...slug]].tsx:2',
    'ALL /api/files/:path/* pages/api/files/[...path].js:1',
    'ALL /api pages/api/index.ts:1',
    'ALL /api/users/:id pages/api/users/[id].ts:2',
  ]);
});

test('Pages Router: an API file with no default export is reported', () => {
  assert.deepEqual(warningsOf([f('pages/api/util.ts', 'export const x = 1;\n')]), ['unsupported_route pages/api/util.ts']);
});

// --- robustness ------------------------------------------------------------------------------

test('unparseable route files are reported, never thrown', () => {
  const r = discoverNextRoutes([f('app/x/route.ts', 'export function GET( {')]);
  assert.ok(r.warnings.some((w) => w.kind === 'parse_error'));
});

test('node_modules and oversized files are never read', () => {
  const files = [f('node_modules/pkg/app/x/route.js', GET), f('app/big/route.ts', `${GET}//${'x'.repeat(1024 * 1024)}`)];
  assert.deepEqual(routesOf(files), []);
  assert.deepEqual(warningsOf(files), ['skipped_file app/big/route.ts']);
});

// --- matching real request paths ---------------------------------------------------------------

test('discovered patterns match request paths the way Next.js routes them', () => {
  const { routes } = discoverNextRoutes([
    f('app/api/users/[id]/route.ts', 'export function GET() {}\nexport function DELETE() {}\n'),
    f('app/api/files/[...path]/route.ts', GET),
    f('app/api/docs/[[...slug]]/route.ts', GET),
    f('pages/api/legacy.ts', 'export default function h() {}\n'),
  ]);
  assert.equal(matchRoute('/api/users/42', 'DELETE', routes)?.pattern, '/api/users/:id');
  assert.equal(matchRoute('/api/users/42', 'POST', routes), null, 'POST is not exported');
  assert.equal(matchRoute('/api/users/42', 'HEAD', routes)?.method, 'HEAD');
  assert.equal(matchRoute('/api/files/a/b/c.txt', 'GET', routes)?.pattern, '/api/files/:path/*');
  assert.equal(matchRoute('/api/files', 'GET', routes), null, '[...path] needs at least one segment');
  assert.equal(matchRoute('/api/docs', 'GET', routes)?.pattern, '/api/docs/*', '[[...slug]] matches zero segments');
  assert.equal(matchRoute('/api/legacy', 'PUT', routes)?.method, 'ALL');
});

// --- discoverRoutes -----------------------------------------------------------------------------

test('discoverRoutes merges Express and Next.js routes and reports shared warnings once', () => {
  const files = [
    f('api/server.js', `const express = require('express');\nconst app = express();\napp.post('/webhook', h);\n`),
    config('web/'),
    f('web/app/api/x/route.ts', 'export function POST() {}\n'),
    f('web/app/broken/route.ts', 'export function GET( {'),
  ];
  const r = discoverRoutes(files);
  assert.deepEqual(r.routes.map((x) => `${x.framework} ${x.method} ${x.pattern}`), ['express POST /webhook', 'nextjs POST /api/x']);
  assert.equal(r.warnings.filter((w) => w.kind === 'parse_error' && w.file === 'web/app/broken/route.ts').length, 1);
});
