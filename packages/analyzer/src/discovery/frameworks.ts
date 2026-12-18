/**
 * Which web framework(s) a repo looks like, from file names and dependency manifests, for the
 * "framework not supported" notice (DECISIONS #57). Deterministic and pure: no LLM, no I/O.
 * Manifests come from the repo, which is untrusted (THREAT_MODEL T6): they are size-capped,
 * parsed as data (JSON.parse, or line matching for text formats), never executed, and a
 * malformed one is skipped. A detection only names a framework; it never gates analysis.
 */
import { z } from 'zod';
import type { SourceFile } from './express.js';

export interface FrameworkInfo {
  name: string;
  /** Route discovery exists for it (discoverRoutes). */
  supported: boolean;
}

export const FRAMEWORKS = {
  express: { name: 'Express', supported: true },
  nextjs: { name: 'Next.js', supported: true },
  fastify: { name: 'Fastify', supported: false },
  koa: { name: 'Koa', supported: false },
  hono: { name: 'Hono', supported: false },
  nestjs: { name: 'NestJS', supported: false },
  hapi: { name: 'hapi', supported: false },
  sveltekit: { name: 'SvelteKit', supported: false },
  nuxt: { name: 'Nuxt', supported: false },
  remix: { name: 'Remix', supported: false },
  django: { name: 'Django', supported: false },
  fastapi: { name: 'FastAPI', supported: false },
  flask: { name: 'Flask', supported: false },
  rails: { name: 'Ruby on Rails', supported: false },
  laravel: { name: 'Laravel', supported: false },
  symfony: { name: 'Symfony', supported: false },
  wordpress: { name: 'WordPress', supported: false },
  go: { name: 'Go', supported: false },
  java: { name: 'Java (Spring and others)', supported: false },
  dotnet: { name: '.NET', supported: false },
  rust: { name: 'Rust', supported: false },
} as const satisfies Record<string, FrameworkInfo>;
export type FrameworkId = keyof typeof FRAMEWORKS;

/** Manifests whose contents name a framework. Everything else is detected from paths alone. */
export const MANIFEST_FILE = /(^|\/)(package\.json|requirements[\w.-]*\.txt|pyproject\.toml|Pipfile|Gemfile|composer\.json)$/;
export const MAX_MANIFEST_BYTES = 256 * 1024;
export const MAX_MANIFEST_FILES = 10;

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'coverage', '.next', 'out', 'vendor', '.venv', 'venv']);

/** File path signals. */
const PATH_SIGNALS: [RegExp, FrameworkId][] = [
  [/(^|\/)next\.config\.(js|mjs|cjs|ts|mts)$/, 'nextjs'],
  [/(^|\/)manage\.py$/, 'django'],
  [/(^|\/)wp-config(-sample)?\.php$/, 'wordpress'],
  [/(^|\/)wp-content\//, 'wordpress'],
  [/(^|\/)bin\/rails$/, 'rails'],
  [/(^|\/)artisan$/, 'laravel'],
  [/(^|\/)svelte\.config\.(js|mjs|ts)$/, 'sveltekit'],
  [/(^|\/)nuxt\.config\.(js|mjs|ts)$/, 'nuxt'],
  [/(^|\/)go\.mod$/, 'go'],
  [/(^|\/)(pom\.xml|build\.gradle(\.kts)?)$/, 'java'],
  [/\.csproj$/, 'dotnet'],
  [/(^|\/)Cargo\.toml$/, 'rust'],
];

/** package.json dependency → framework. */
const NPM_DEPS: Record<string, FrameworkId> = {
  express: 'express',
  next: 'nextjs',
  fastify: 'fastify',
  koa: 'koa',
  hono: 'hono',
  '@nestjs/core': 'nestjs',
  '@hapi/hapi': 'hapi',
  '@sveltejs/kit': 'sveltekit',
  nuxt: 'nuxt',
  '@remix-run/node': 'remix',
  '@remix-run/server-runtime': 'remix',
};

const COMPOSER_DEPS: Record<string, FrameworkId> = {
  'laravel/framework': 'laravel',
  'symfony/framework-bundle': 'symfony',
};

const DepsSchema = z.record(z.string(), z.unknown());
const PackageJsonSchema = z.object({ dependencies: DepsSchema.optional(), devDependencies: DepsSchema.optional() });
const ComposerJsonSchema = z.object({ require: DepsSchema.optional() });

/** A Python package named as a requirement: at a line start, or quoted in a pyproject/Pipfile list or table. */
function namesPythonPackage(text: string, pkg: string): boolean {
  const name = pkg.replace(/[-_.]/g, '[-_.]');
  return new RegExp(`(^|["'\\s])${name}(\\[[^\\]]*\\])?\\s*([=<>~!;,"'\\s]|$)`, 'im').test(text);
}

function fromManifest(file: SourceFile, out: Set<FrameworkId>) {
  const base = file.path.split('/').pop()!;
  if (file.content.length > MAX_MANIFEST_BYTES) return;
  if (base === 'package.json' || base === 'composer.json') {
    let json: unknown;
    try {
      json = JSON.parse(file.content);
    } catch {
      return;
    }
    if (base === 'package.json') {
      const p = PackageJsonSchema.safeParse(json);
      if (!p.success) return;
      for (const deps of [p.data.dependencies, p.data.devDependencies]) {
        for (const name of Object.keys(deps ?? {})) {
          const id = NPM_DEPS[name];
          if (id) out.add(id);
        }
      }
    } else {
      const c = ComposerJsonSchema.safeParse(json);
      if (!c.success) return;
      for (const name of Object.keys(c.data.require ?? {})) {
        const id = COMPOSER_DEPS[name];
        if (id) out.add(id);
      }
    }
    return;
  }
  if (base === 'Gemfile') {
    if (/^\s*gem\s+["']rails["']/m.test(file.content)) out.add('rails');
    return;
  }
  // requirements*.txt, pyproject.toml, Pipfile: all use # comments.
  const text = file.content.replace(/#.*$/gm, '');
  for (const [pkg, id] of [['django', 'django'], ['fastapi', 'fastapi'], ['flask', 'flask']] as const) {
    if (namesPythonPackage(text, pkg)) out.add(id);
  }
}

const inSkippedDir = (path: string) => path.split('/').slice(0, -1).some((d) => SKIP_DIRS.has(d));

/**
 * Frameworks the repo appears to use, sorted by id. `paths` is every file path in the repo
 * (the tree); `manifests` are the files matching MANIFEST_FILE that were read.
 */
export function detectFrameworks(paths: readonly string[], manifests: readonly SourceFile[]): FrameworkId[] {
  const out = new Set<FrameworkId>();
  for (const p of paths) {
    if (inSkippedDir(p)) continue;
    for (const [re, id] of PATH_SIGNALS) if (re.test(p)) out.add(id);
  }
  for (const m of manifests.slice(0, MAX_MANIFEST_FILES)) {
    if (MANIFEST_FILE.test(m.path) && !inSkippedDir(m.path)) fromManifest(m, out);
  }
  return [...out].sort();
}
