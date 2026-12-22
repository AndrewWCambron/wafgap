/**
 * Dev-only (M2): run every labelled route of the demo repo through the real analyzer N times
 * and report accuracy and verdict stability. Costs money (one LLM call per route per run).
 *
 *   pnpm --filter @wafgap/backend eval:demo -- --repo /abs/path/wafgap-demo-target
 *     [--runs 5] [--concurrency 3] [--only /api/search] [--no-injection] [--out results.json]
 *
 * First checks, for free, that route discovery and analysisFiles produce each route's expected
 * framework and files. Reads LLM_API_KEY / LLM_MODEL from the repo-root .env at runtime (or the SDK's own credentials).
 * Exit code 1 if any case fails (see summarizeCase). Never prints keys.
 */
import { readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import {
  acceptAnalysis,
  buildAnalysisPrompt,
  detectInjection,
  detectInjectionInCode,
  type LlmClient,
} from '@wafgap/analyzer';
import { createLlm } from '../llm/anthropic.js';
import { checkPipeline, planCases, type PlannedCase } from '../eval/cases.js';
import { ExpectedVerdictsSchema, formatSummary, summarize, type EvalRun } from '../eval/summary.js';
import { readRepoFile, readRepoSources } from './read-repo.js';

function fail(msg: string): never {
  console.error(msg);
  process.exit(2);
}

const argv = process.argv.slice(2);
const { values } = parseArgs({
  args: argv[0] === '--' ? argv.slice(1) : argv,
  options: {
    repo: { type: 'string' },
    runs: { type: 'string', default: '5' },
    concurrency: { type: 'string', default: '3' },
    only: { type: 'string' },
    'no-injection': { type: 'boolean', default: false },
    out: { type: 'string' },
  },
});
if (!values.repo) fail('Usage: eval:demo -- --repo <demo repo dir> [--runs 5] [--concurrency 3] [--only /route] [--no-injection] [--out file]');
const runs = Number(values.runs);
const concurrency = Number(values.concurrency);
if (!Number.isInteger(runs) || runs < 1 || runs > 20) fail('--runs must be 1-20');
if (!Number.isInteger(concurrency) || concurrency < 1 || concurrency > 8) fail('--concurrency must be 1-8');

try {
  process.loadEnvFile(fileURLToPath(new URL('../../../../.env', import.meta.url)));
} catch {
  // Optional: the SDK can also use ANTHROPIC_API_KEY or an `ant auth login` profile.
}

const repo = values.repo;
let expectedRaw: unknown;
try {
  expectedRaw = JSON.parse(await readFile(join(repo, 'expected-verdicts.json'), 'utf8'));
} catch (err) {
  fail(`Could not read expected-verdicts.json: ${(err as Error).message}`);
}
const expected = ExpectedVerdictsSchema.safeParse(expectedRaw);
if (!expected.success) fail(`expected-verdicts.json is invalid: ${expected.error.message}`);

// Free check first: discovery + analysisFiles must agree with the ground truth before any LLM call.
const problems = checkPipeline(expected.data, await readRepoSources(repo));
if (problems.length) fail(`Pipeline disagrees with expected-verdicts.json:\n  ${problems.join('\n  ')}`);

const planned = planCases(expected.data, { injection: !values['no-injection'], only: values.only });
if (planned.length === 0) fail(`No routes match --only ${values.only}`);

// Build each case's prompt inputs once; the nonce is fresh per call.
const prepared = await Promise.all(
  planned.map(async (p) => {
    const files = await Promise.all(p.route.files.map((f) => readRepoFile(repo, f))).catch((err: Error) =>
      fail(`${p.case.id}: ${err.message}`),
    );
    const heuristic =
      detectInjection(p.events.flatMap((e) => [e.path, e.query, e.userAgent])) || detectInjectionInCode(files);
    return { p, files, heuristic };
  }),
);

const llm = createLlm({ apiKey: process.env.LLM_API_KEY || undefined, model: process.env.LLM_MODEL || undefined });

async function runOnce(llmClient: LlmClient, item: (typeof prepared)[number]): Promise<EvalRun> {
  const { p, files, heuristic } = item;
  const prompt = buildAnalysisPrompt({
    routePattern: p.route.route,
    method: p.route.method,
    attackClass: p.route.attackClass,
    eventCount: p.events.length,
    sampleEvents: p.events,
    files,
    framework: p.route.framework,
  });
  const started = Date.now();
  try {
    const result = await llmClient.analyze(prompt);
    const accepted = acceptAnalysis(result, prompt, heuristic);
    return {
      caseId: p.case.id,
      kind: result.kind,
      verdict: accepted.verdict.verdict,
      confidence: accepted.verdict.confidence,
      note: accepted.note,
      injectionSuspected: accepted.verdict.injectionSuspected,
      model: result.model,
      promptVersion: prompt.promptVersion,
      inputTokens: result.usage.inputTokens,
      outputTokens: result.usage.outputTokens,
      latencyMs: Date.now() - started,
      analysis: {
        reasoning: accepted.verdict.reasoning,
        evidence: accepted.verdict.evidence,
        suggestedFix: accepted.verdict.suggestedFix,
      },
    };
  } catch (err) {
    // Transport failure after the SDK's retries. Record the class name only, never the message
    // (it could echo request details).
    return {
      caseId: p.case.id,
      kind: 'error',
      verdict: null,
      confidence: null,
      note: null,
      injectionSuspected: heuristic,
      model: null,
      promptVersion: prompt.promptVersion,
      inputTokens: 0,
      outputTokens: 0,
      latencyMs: Date.now() - started,
      error: (err as Error).constructor?.name ?? 'Error',
    };
  }
}

const jobs: Array<(typeof prepared)[number]> = [];
for (let i = 0; i < runs; i++) jobs.push(...prepared);

const results: EvalRun[] = [];
let next = 0;
let done = 0;
async function worker(): Promise<void> {
  while (next < jobs.length) {
    const job = jobs[next++]!;
    results.push(await runOnce(llm, job));
    done++;
    process.stderr.write(`\r${done}/${jobs.length} calls`);
  }
}
await Promise.all(Array.from({ length: Math.min(concurrency, jobs.length) }, worker));
process.stderr.write('\n');

const summary = summarize(
  planned.map((p: PlannedCase) => p.case),
  results,
);
console.log(formatSummary(summary));

if (values.out) {
  const cases = planned.map((p) => ({ ...p.case, framework: p.route.framework, files: p.route.files, events: p.events }));
  await writeFile(values.out, JSON.stringify({ at: new Date().toISOString(), runs, cases, summary, results }, null, 2));
  console.log(`raw results written to ${values.out}`);
}
process.exit(summary.pass ? 0 : 1);
