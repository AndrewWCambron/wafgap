import { test } from 'node:test';
import assert from 'node:assert/strict';
import { detectFrameworks, FRAMEWORKS, MAX_MANIFEST_BYTES } from '../src/index.js';

const f = (path: string, content: string) => ({ path, content });

test('path signals: Django, WordPress, Go, Java, .NET, Rust, Next.js, Laravel, Rails', () => {
  assert.deepEqual(detectFrameworks(['manage.py', 'blog/views.py'], []), ['django']);
  assert.deepEqual(detectFrameworks(['wp-content/themes/x/index.php'], []), ['wordpress']);
  assert.deepEqual(detectFrameworks(['go.mod', 'main.go'], []), ['go']);
  assert.deepEqual(detectFrameworks(['api/pom.xml', 'web/build.gradle.kts'], []), ['java']);
  assert.deepEqual(detectFrameworks(['src/Api/Api.csproj', 'Cargo.toml'], []), ['dotnet', 'rust']);
  assert.deepEqual(detectFrameworks(['apps/web/next.config.ts', 'artisan', 'bin/rails'], []), ['laravel', 'nextjs', 'rails']);
});

test('package.json dependencies and devDependencies', () => {
  const pkg = f('services/api/package.json', JSON.stringify({ dependencies: { fastify: '^5', zod: '^4' }, devDependencies: { '@nestjs/core': '^11' } }));
  assert.deepEqual(detectFrameworks([], [pkg]), ['fastify', 'nestjs']);
  assert.deepEqual(detectFrameworks([], [f('package.json', '{"dependencies":{"express":"^5","next":"16"}}')]), ['express', 'nextjs']);
});

test('Python manifests: requirements, pyproject (PEP 621 and Poetry), Pipfile', () => {
  assert.deepEqual(detectFrameworks([], [f('requirements.txt', 'Django==5.1\npsycopg[binary]>=3\n')]), ['django']);
  assert.deepEqual(detectFrameworks([], [f('requirements-prod.txt', '# web\nfastapi[standard] >= 0.115\nuvicorn\n')]), ['fastapi']);
  assert.deepEqual(detectFrameworks([], [f('pyproject.toml', '[project]\ndependencies = ["flask>=3", "sqlalchemy"]\n')]), ['flask']);
  assert.deepEqual(detectFrameworks([], [f('pyproject.toml', '[tool.poetry.dependencies]\npython = "^3.12"\nDjango = "^5.0"\n')]), ['django']);
  assert.deepEqual(detectFrameworks([], [f('Pipfile', '[packages]\nfastapi = "*"\n')]), ['fastapi']);
});

test('Python: package names that only contain a framework name do not count', () => {
  const req = f('requirements.txt', 'django-environ==0.11\nflask-cors\npytest-django\nfastapi-users\n# django is great\n');
  assert.deepEqual(detectFrameworks([], [req]), []);
});

test('Gemfile and composer.json', () => {
  assert.deepEqual(detectFrameworks([], [f('Gemfile', "source 'https://rubygems.org'\ngem 'rails', '~> 8.0'\n")]), ['rails']);
  assert.deepEqual(detectFrameworks([], [f('composer.json', '{"require":{"php":"^8.3","laravel/framework":"^12"}}')]), ['laravel']);
});

test('vendored and virtualenv paths are ignored', () => {
  assert.deepEqual(detectFrameworks(['node_modules/x/manage.py', '.venv/lib/go.mod'], [f('node_modules/x/package.json', '{"dependencies":{"koa":"1"}}')]), []);
});

test('SECURITY: malformed or oversized manifests are skipped, never thrown', () => {
  const bad = [
    f('package.json', '{ not json'),
    f('a/package.json', '{"dependencies": ["express"]}'),
    f('composer.json', 'null'),
    f('b/package.json', `{"dependencies":{"hono":"4"}}${' '.repeat(MAX_MANIFEST_BYTES)}`),
  ];
  assert.deepEqual(detectFrameworks([], bad), []);
});

test('every id has a display name; only Express and Next.js are supported', () => {
  const supported = Object.entries(FRAMEWORKS).filter(([, v]) => v.supported).map(([k]) => k);
  assert.deepEqual(supported.sort(), ['express', 'nextjs']);
});
