# WAFGap

A hosted service that finds which endpoints of a web app are **only safe because Cloudflare's WAF blocks attacks**. It polls Cloudflare firewall events, groups them into findings (route × method × attack class), has an LLM read the route's source code from GitHub, and reports `likely_exposed` / `likely_handled` / `unclear` / `not_applicable`.

Read these before non-trivial work. They are the source of truth:
- `docs/ARCHITECTURE.md`: components, job flow, API surface
- `docs/THREAT_MODEL.md`: security rules (non-negotiable)
- `docs/ROADMAP.md`: milestones; **work only on the current milestone**
- `docs/DECISIONS.md`: past decisions; append when you make a new one

## Stack
- pnpm workspaces monorepo, TypeScript everywhere, ESM, Node 24 LTS (>=22 works)
- `apps/web`: Next.js (App Router) on Vercel, Clerk, Tailwind
- `services/backend`: Fastify API (Lambda behind API Gateway HTTP API) + SQS-triggered worker Lambda; same package, separate handlers
- `packages/shared`: zod schemas/types shared by web and backend (API contracts, verdict schema)
- `packages/cloudflare`: GraphQL queries + response schemas
- `packages/osv`: OSV.dev client (vulnerability ID → affected packages and version ranges, following aliases one hop), response schemas, in-memory cache
- `packages/analyzer`: attack classification, route discovery (Express, Next.js; `discoverRoutes`), route matching, injection heuristic, prompt building, verdict validation
- `supabase/migrations`: SQL migrations, **the schema source of truth**; Kysely + kysely-codegen for typed queries
- `infra`: AWS CDK (TypeScript)
- Tests: `node:test` via `tsx` (`node --import tsx --test`). No Jest/Vitest unless we decide otherwise in DECISIONS.md

## Commands
```bash
pnpm install
pnpm typecheck                         # all packages
pnpm test                              # all packages (backend tests need the local DB: pnpm db:start)
pnpm --filter @wafgap/analyzer test    # one package
pnpm db:start                          # local Supabase (Docker)
pnpm db:reset                          # re-apply all migrations locally
pnpm db:new <name>                     # new migration file
pnpm --filter @wafgap/backend db:codegen   # regenerate Kysely types from the local DB
pnpm --filter @wafgap/backend eval:demo -- --repo <abs path to wafgap-demo-target>   # live LLM eval, costs ~$0.85
```
Before saying a task is done: `pnpm typecheck && pnpm test` must pass. Paste the summary line.

## Security rules: never break these
1. **Never log, return or persist a plaintext Cloudflare token.** Encrypt with the KMS helper on the way in; decrypt only inside the job or request that needs it.
2. **Every `/projects/:id/**` handler loads the project through `requireProject(userId, projectId)`.** No raw `select ... where id = $1` for projects. Return 404 for projects the user doesn't own.
3. **Attack data and repo code are untrusted LLM input.** Only build prompts through `buildAnalysisPrompt` (nonce-delimited). Only accept LLM output through `validateVerdict`. Never give the LLM any tools: the verdict comes back through structured outputs (`output_config.format`).
4. **Deterministic code gates; the LLM only judges.** Route matching, attack classification, caps and dedupe never depend on LLM output. An LLM verdict never hides raw event counts.
5. **Never request or store `clientIP`.**
6. **LLM calls are per finding, never per event**, and respect `MAX_ANALYSES_PER_PROJECT_PER_DAY` and the global daily cap.
7. Secrets come from env vars (locally `.env`, in AWS Secrets Manager). Never hardcode them, and never read `.env` files into the conversation.
8. Webhooks: verify the HMAC with a constant-time comparison before parsing the body.

If a task seems to require breaking one of these, stop and ask.

## Conventions
- Validate all external input with zod at the boundary (HTTP bodies, query params, Cloudflare responses, GitHub responses, LLM output).
- API request/response schemas live in `packages/shared` so web and backend share them.
- Pagination: cursor-based on `(timestamp DESC, id DESC)`, with an opaque base64url cursor. Never OFFSET.
- DB: snake_case columns; TS: camelCase. Map at the repository layer.
- Errors: throw typed errors (`NotFoundError`, `ValidationError`, `UpstreamError`). One Fastify error handler maps them to HTTP. No stack traces in responses.
- Retries: exponential backoff with jitter for Cloudflare/GitHub/LLM on 429/5xx; max 5 attempts; respect `Retry-After`.
- Keep functions pure where possible (the analyzer has no I/O). I/O lives in `services/backend`.
- Imports inside packages use `.js` extensions (ESM); packages export `./src/index.ts` directly. **Exception: `packages/shared`** has extensionless relative imports, because Next.js (Turbopack) bundles it and doesn't map `.js` to `.ts` (DECISIONS #37; a test enforces it).
- No new dependencies without saying why in your response. Prefer the standard library.
- Small, focused commits. Conventional commit messages (`feat(analyzer): ...`).

## How to work in this repo
1. Read the current milestone in `docs/ROADMAP.md`. If a task isn't in it, ask before doing it.
2. For anything bigger than a small fix, outline a plan first (files to touch, tests to add) and wait for approval.
3. Write or update tests alongside the code. Security-relevant logic (auth scoping, validation, sanitization) always gets tests.
4. Run `pnpm typecheck && pnpm test`.
5. Tick the roadmap checkbox, and add a DECISIONS.md row if you chose between real alternatives.
6. Work on a branch, never on `main`: `git switch main && git pull`, then `git switch -c <type>/<short-name>` before the first edit. When checks pass, commit, `git push -u origin <branch>`, and open a PR with `gh pr create` (end the body with the attribution line). The human reviews and merges on GitHub; never merge, force-push or push `main`.

## Ask first (don't just do it)
- Schema changes (new migration), new dependencies, new AWS resources (cost), changes to the prompt or verdict schema (bump `PROMPT_VERSION`), anything touching auth or token encryption.

## Gotchas
- Cloudflare GraphQL can return HTTP 200 with `errors[]`. Always check it.
- Some firewall event field names in `packages/cloudflare/src/queries.ts` are unverified. Confirm them via introspection before relying on them.
- Request bodies are not in firewall events (payload logging is Enterprise-only). Design for metadata only.
- Supabase's auto-generated Data API must stay disabled; the backend connects with the pooler URL (transaction mode). Don't use prepared statements with the transaction pooler.
- One request can match several WAF rules: dedupe on `(project_id, request_id, match_index)` (`request_id` is Cloudflare's Ray ID).
