# packages/analyzer

Pure, deterministic security logic plus prompt building. **No I/O in this package**: no network, no DB, no env vars. The LLM client wrapper (M2) lives here only as an interface plus an implementation that takes an injected `fetch`/SDK client.

Files:
- `classify.ts`: rule description / request content → `AttackClass`. Description wins over content.
- `routes.ts`: concrete path → most specific route pattern (`:param`, `*`).
- `injection.ts`: heuristic prompt-injection detector (URL-decodes up to 2 levels).
- `prompt.ts`: `buildAnalysisPrompt`, `SYSTEM_PROMPT`, the `submit_verdict` tool (JSON Schema from zod).
- `validate.ts`: `validateVerdict`, which never throws and downgrades to `unclear` on any doubt.

Rules:
- Changing `SYSTEM_PROMPT`, the user prompt layout or `LlmVerdictSchema` → bump `PROMPT_VERSION` in `packages/shared/src/verdict.ts`, and say so.
- Every bug found in classification or matching gets a regression test in `test/analyzer.test.ts` first.
- Untrusted text must always pass through `neutralize()` + `clip()` and sit inside the nonce-tagged blocks.
- Prefer false negatives in `detectInjection` over flagging normal traffic: it flags, it doesn't block.
- Route discovery (M2) goes in `src/discovery/express.ts`. Parse with a real parser (e.g. `@babel/parser` or `typescript`'s compiler API), not regex.
