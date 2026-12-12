# packages/analyzer

Pure, deterministic security logic plus prompt building. **No I/O in this package**: no network, no DB, no env vars. The LLM client wrapper (M2) lives here only as an interface plus an implementation that takes an injected `fetch`/SDK client.

Files:
- `classify.ts`: rule description / request content → `AttackClass`. Description wins over content.
- `routes.ts`: concrete path → most specific route pattern (`:param`, `*`).
- `injection.ts`: heuristic prompt-injection detector (URL-decodes up to 2 levels).
- `prompt.ts`: `buildAnalysisPrompt`, `SYSTEM_PROMPT`.
- `llm.ts`: the `LlmClient` provider interface (`analyze(BuiltPrompt)` → `verdict` | `refusal` | `incomplete`, plus model and token usage).
- `llm-anthropic.ts`: `createAnthropicLlm(client)`, takes an injected SDK client. Claude Opus 5.5, effort `high`, structured outputs from `LlmVerdictSchema`, server-side refusal fallback. Never sends `tools`.
- `validate.ts`: `validateVerdict`, which never throws and downgrades to `unclear` on any doubt.
- `discovery/express.ts`: `discoverExpressRoutes(files)` → `{ routes, warnings }`. @babel/parser, parse only (never executes repo code); tracks express()/Router() bindings, follows `use()` mounts across CJS/ESM files; falls back to `app`/`router`/`*Router` receivers with an `untracked_receiver` warning.
- `discovery/paths.ts`: Express 4/5 path syntax → `matchRoute` patterns (`*splat` → `*`, `{/:id}` and `:id?` expand to both variants, regex paths rejected).

Rules:
- Changing `SYSTEM_PROMPT`, the user prompt layout or `LlmVerdictSchema` → bump `PROMPT_VERSION` in `packages/shared/src/verdict.ts`, and say so.
- Every bug found in classification or matching gets a regression test in `test/analyzer.test.ts` first.
- Untrusted text must always pass through `neutralize()` + `clip()` and sit inside the nonce-tagged blocks.
- Prefer false negatives in `detectInjection` over flagging normal traffic: it flags, it doesn't block.
- Route discovery parses with @babel/parser, never regex, and never executes repo code. Every discovery bug gets a fixture test in `test/discovery.test.ts`. Keep the size/count/nesting limits: repo code is untrusted (THREAT_MODEL T6).
