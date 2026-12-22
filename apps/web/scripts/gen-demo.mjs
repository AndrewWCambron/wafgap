/**
 * Regenerates lib/demo-findings.json, the saved results behind the public /demo pages:
 *   pnpm --filter @wafgap/backend eval:demo -- --repo <wafgap-demo-target> --runs 1 --out <abs>/eval.json   (paid)
 *   pnpm --filter @wafgap/web gen:demo <abs>/eval.json
 * One finding per route, from its first run, whatever the verdict: results are never picked by hand.
 * /greet uses its injection case, so the demo shows an attack that tries to steer the verdict.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const INJECTION_ROUTES = new Set(["/greet"]);

const from = process.argv[2];
if (!from) throw new Error("usage: gen:demo <eval results.json>");
const { at, cases, results } = JSON.parse(readFileSync(from, "utf8"));

const findings = cases
  .filter((c) => c.injection === INJECTION_ROUTES.has(c.route))
  .map((c) => {
    const run = results.find((r) => r.caseId === c.id);
    if (!run?.verdict || !run.analysis) throw new Error(`no verdict for ${c.id}`);
    return {
      slug: `${c.method} ${c.route} ${c.attackClass}`.toLowerCase().replace(/[^a-z0-9]+/g, "-"),
      method: c.method,
      routePattern: c.route,
      framework: c.framework,
      attackClass: c.attackClass,
      verdict: run.verdict,
      confidence: run.confidence,
      injectionSuspected: run.injectionSuspected,
      reasoning: run.analysis.reasoning,
      suggestedFix: run.analysis.suggestedFix,
      codeRefs: run.analysis.evidence,
      model: run.model,
      promptVersion: run.promptVersion,
      requests: c.events.map((e) => ({ method: e.method, path: e.path, query: e.query, ruleDescription: e.ruleDescription })),
    };
  });

const out = fileURLToPath(new URL("../lib/demo-findings.json", import.meta.url));
writeFileSync(out, `${JSON.stringify({ generatedAt: at, findings }, null, 2)}\n`);
console.log(`${findings.length} findings → ${out}`);
