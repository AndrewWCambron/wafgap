# packages/analyzer

Pure, deterministic security logic plus prompt building. **No I/O in this package**: no network, no DB, no env vars. The LLM client wrapper (M2) lives here only as an interface plus an implementation that takes an injected `fetch`/SDK client.

Files:
- `classify.ts`: rule description / request content → `AttackClass`. Description wins over content.
- `routes.ts`: concrete path → most specific route pattern (`:param`, `*`).
- `injection.ts`: heuristic prompt-injection detector. `normalizeForScan` undoes URL encoding, HTML entities, `\u`/`\x` escapes, invisible characters and styled letters (NFKC), on at most `MAX_SCAN_CHARS` per text. `detectInjection` (attack data: strong + weak patterns), `detectInjectionInCode` (comments and string literals only, strong patterns).
- `prompt.ts`: `buildAnalysisPrompt`, `SYSTEM_PROMPT`.
- `llm.ts`: the `LlmClient` provider interface (`analyze(BuiltPrompt)` → `verdict` | `refusal` | `incomplete`, plus model and token usage).
- `llm-anthropic.ts`: `createAnthropicLlm(client)`, takes an injected SDK client. Claude Opus 5.5, effort `high`, structured outputs from `LlmVerdictSchema`, server-side refusal fallback. Never sends `tools`.
- `validate.ts`: `acceptAnalysis` (the only entry point for LLM results: refusal / incomplete / verdict → stored verdict) and `validateVerdict`, which never throws and downgrades to `unclear` on any doubt, including suspected injection with a `likely_handled`/`not_applicable` verdict.
- `vuln-ids.ts`: `extractVulnIds(description)` → `{ id, kind: 'cve' | 'ghsa', via: 'explicit' | 'alias' }[]` (M2.5). Explicit `CVE:CVE-…`, `(CVE-…)` and `GHSA-…` IDs win; `VULN_ALIASES` maps managed-rule names that name no ID. **Add an alias only for a rule name seen in real firewall events or in the zone's managed ruleset (Rulesets API)**, with a test. `test/fixtures/cf-managed-free-ruleset.txt` holds the real Free Managed Ruleset descriptions: refresh it when Cloudflare adds rules.
- `discovery/express.ts`: `discoverExpressRoutes(files)` → `{ routes, warnings }`. @babel/parser, parse only (never executes repo code); tracks express()/Router() bindings, follows `use()` mounts across CJS/ESM files; falls back to `app`/`router`/`*Router` receivers with an `untracked_receiver` warning.
- `discovery/paths.ts`: Express 4/5 path syntax → `matchRoute` patterns (`*splat` → `*`, `{/:id}` and `:id?` expand to both variants, regex paths rejected).

Rules:
- Changing `SYSTEM_PROMPT`, the user prompt layout or `LlmVerdictSchema` → bump `PROMPT_VERSION` in `packages/shared/src/verdict.ts`, and say so.
- Every bug found in classification or matching gets a regression test in `test/analyzer.test.ts` first.
- Untrusted text must always pass through `neutralize()` + `clip()` and sit inside the nonce-tagged blocks.
- Prefer false negatives in `detectInjection` over flagging normal traffic: it flags (and blocks a "safe" verdict), it doesn't block analysis. New patterns that could match ordinary code go in `WEAK` (attack data only). Every new pattern gets a false-positive test.
- Route discovery parses with @babel/parser, never regex, and never executes repo code. Every discovery bug gets a fixture test in `test/discovery.test.ts`. Keep the size/count/nesting limits: repo code is untrusted (THREAT_MODEL T6).
