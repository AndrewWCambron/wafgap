# WAFGap

A hosted service that finds which endpoints of a web app are only safe because Cloudflare's WAF blocks attacks. It polls Cloudflare firewall events, groups them into findings (route × method × attack class), has an LLM read the route's source code from GitHub, and reports `likely_exposed` / `likely_handled` / `unclear` / `not_applicable`.

Source of truth, read before non-trivial work: `docs/ARCHITECTURE.md` (components, job flow, API), `docs/THREAT_MODEL.md` (security rules), `docs/ROADMAP.md` (work on the current milestone), `docs/DECISIONS.md` (append a row when you choose between real alternatives). Each package has its own `CLAUDE.md` with local rules.

## Commands
```bash
pnpm install
./scripts/check.sh                     # lint + typecheck + all tests; starts local Postgres if needed. CI runs the same script
pnpm --filter @wafgap/analyzer test    # one package
pnpm db:start / pnpm db:reset          # local Supabase (Docker); reset re-applies all migrations
pnpm db:new <name> < /dev/null         # new migration file (reads stdin otherwise and hangs)
pnpm --filter @wafgap/backend db:codegen   # regenerate Kysely types after a schema change
pnpm --filter @wafgap/backend eval:demo -- --repo <abs path to wafgap-demo-target>   # live LLM eval, ~$0.85: ask first
```
A Stop hook runs `scripts/check.sh` when you finish a turn that changed code. Use the verify skill to show a change works, and paste the check summary line when you report done.

## Security rules
These are what make WAFGap trustworthy to customers. If a task seems to need breaking one, stop and ask.
1. A Cloudflare token or Slack webhook URL is never logged, returned or stored in plaintext, because either one gives control of the customer's account or channel. Encrypt it with `TokenCipher` on the way in and decrypt it only inside the job or request that uses it.
2. Every `/projects/:id/**` handler loads the project through `requireProject`, and returns 404 for projects the user doesn't own, so that one user can never see another user's data.
3. Attack data and repo code are attacker-controlled LLM input. Build prompts only with `buildAnalysisPrompt` (nonce-delimited), accept output only through `validateVerdict`, and give the LLM no tools: the verdict comes back through structured outputs.
4. Deterministic code makes the decisions (route matching, attack classification, caps, dedupe) and the LLM only judges. A verdict never hides raw event counts.
5. Never request or store `clientIP`: it's personal data about the customer's visitors, and we don't need it.
6. LLM calls are per finding, never per event, and respect the per-project and global daily caps. That keeps cost bounded.
7. Secrets come from env vars (`.env` locally, Secrets Manager in AWS). Don't hardcode them or read `.env` files.
8. Webhooks verify the HMAC (constant-time) over the raw body before parsing it.

## Conventions
- Validate all external input with zod at the boundary (HTTP, Cloudflare, GitHub, Stripe, LLM output). API schemas live in `packages/shared`.
- Pagination is cursor-based on `(timestamp DESC, id DESC)` with an opaque base64url cursor, never OFFSET.
- DB columns are snake_case and TS is camelCase; map them in the repository layer. `supabase/migrations` is the schema source of truth.
- Throw typed errors (`NotFoundError`, `ValidationError`, `UpstreamError`); one Fastify error handler maps them. No stack traces in responses.
- Retry Cloudflare/GitHub/LLM calls on 429/5xx with jittered backoff, at most 5 attempts, honoring `Retry-After`.
- The analyzer stays pure (no I/O); I/O lives in `services/backend`.
- Imports inside packages use `.js` extensions, except `packages/shared`, which Turbopack bundles and which uses extensionless imports (DECISIONS #37; a test enforces it).
- Tests use `node:test` via `tsx`, not Jest or Vitest.
- Say why in your response when adding a dependency; prefer the standard library.

## Workflow
- Work on a branch from an up-to-date `main` (`<type>/<short-name>`). Commit with conventional messages, `git push -u origin <branch>`, and open a PR with `gh pr create`. The human reviews and merges; don't merge or push to `main`.
- Write tests alongside the code. Security-relevant logic (auth scoping, validation, sanitization) always gets tests, including a two-user isolation test for every project route.
- Ask first before: schema changes, new dependencies, new AWS resources (they cost money), prompt or verdict schema changes (bump `PROMPT_VERSION`), and anything touching auth or token encryption.
- For anything bigger than a small fix, outline a plan (files, tests) and wait for approval.

## Gotchas
- Cloudflare GraphQL can return HTTP 200 with `errors[]`. Always check it.
- Some firewall event field names in `packages/cloudflare/src/queries.ts` are unverified; confirm them via introspection (`cf:introspect`) before relying on them.
- Request bodies aren't in firewall events (payload logging is Enterprise-only). Design for metadata only.
- Supabase's Data API stays disabled. The backend uses the transaction pooler URL, so no prepared statements.
- One request can match several WAF rules: dedupe on `(project_id, request_id, match_index)` (`request_id` is the Ray ID).
