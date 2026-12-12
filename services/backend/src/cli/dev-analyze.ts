/**
 * Dev-only (M2): run ONE real LLM analysis against files from a local checkout. Costs money.
 *
 *   pnpm --filter @wafgap/backend dev:analyze -- --repo <dir> --file src/app.js [--file ...]
 *     --route /search --method GET --attack sqli [--query "q=1' OR 1=1--"] [--rule "SQLi"]
 *
 * Reads LLM_API_KEY / LLM_MODEL from the repo-root .env at runtime (or the SDK's own credentials).
 * Prints the validated verdict, the model that answered and token usage. Never prints keys.
 */
import { readFileSync, realpathSync } from 'node:fs';
import { relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { AttackClassSchema } from '@wafgap/shared';
import { buildAnalysisPrompt, detectInjection, validateVerdict } from '@wafgap/analyzer';
import { createLlm } from '../llm/anthropic.js';

function fail(msg: string): never {
  console.error(msg);
  process.exit(1);
}

const argv = process.argv.slice(2);
const { values } = parseArgs({
  args: argv[0] === '--' ? argv.slice(1) : argv,
  options: {
    repo: { type: 'string' },
    file: { type: 'string', multiple: true },
    route: { type: 'string' },
    method: { type: 'string', default: 'GET' },
    attack: { type: 'string' },
    query: { type: 'string' },
    rule: { type: 'string' },
  },
});
if (!values.repo || !values.file?.length || !values.route || !values.attack) {
  fail('Usage: dev:analyze -- --repo <dir> --file <path> [--file ...] --route </path> --method GET --attack sqli');
}
const attack = AttackClassSchema.safeParse(values.attack);
if (!attack.success) fail(`Unknown attack class: ${values.attack}`);

try {
  process.loadEnvFile(fileURLToPath(new URL('../../../../.env', import.meta.url)));
} catch {
  // Optional: the SDK can also use ANTHROPIC_API_KEY or an `ant auth login` profile.
}

const root = realpathSync(values.repo);
const files = values.file.map((f) => {
  const abs = realpathSync(resolve(root, f));
  const rel = relative(root, abs);
  if (rel.startsWith('..') || rel.startsWith(sep)) fail(`File is outside the repo: ${f}`);
  return { path: rel.split(sep).join('/'), content: readFileSync(abs, 'utf8') };
});

const sampleEvents = [
  {
    method: values.method,
    path: values.route,
    query: values.query ?? null,
    userAgent: 'dev-analyze',
    ruleDescription: values.rule ?? null,
    source: 'firewallManaged',
  },
];
const prompt = buildAnalysisPrompt({
  routePattern: values.route,
  method: values.method,
  attackClass: attack.data,
  eventCount: 1,
  sampleEvents,
  files,
  framework: 'express',
});

const llm = createLlm({ apiKey: process.env.LLM_API_KEY || undefined, model: process.env.LLM_MODEL || undefined });
const result = await llm.analyze(prompt);
const heuristic = detectInjection(sampleEvents.flatMap((e) => [e.path, e.query, e.userAgent]));
const out =
  result.kind === 'verdict'
    ? validateVerdict(result.raw, prompt.providedFiles, heuristic)
    : { verdict: null, note: result.kind === 'refusal' ? `refused:${result.category ?? 'unknown'}` : result.reason };
console.log(
  JSON.stringify({ kind: result.kind, model: result.model, usage: result.usage, promptVersion: prompt.promptVersion, ...out }, null, 2),
);
