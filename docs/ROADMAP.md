# Roadmap

Work **one milestone at a time**, in order. Each milestone ends with something demoable and with all checks passing (`pnpm typecheck && pnpm test && pnpm lint`). Tick boxes as you finish them.

## M0 — Foundations ✅ (starter kit)
- [x] Architecture, threat model, setup checklist
- [x] Initial DB migration (`supabase/migrations`)
- [x] Cloudflare GraphQL queries
- [x] Verdict schema + LLM prompt builder
- [x] Route matcher + attack classifier (with tests)
- [x] Claude Code steering files

## M1 — Ingest locally (CLI, no web, no AWS)
Goal: `pnpm --filter @wafgap/backend dev:poll -- --zone <id>` pulls real events into local Supabase.
- [ ] `packages/cloudflare`: `fetchZoneSettings`, `fetchFirewallEvents` (paged, windowed by `maxDuration`), typed with zod, retries with backoff on 429/5xx
- [ ] Verify field names via introspection, then update `queries.ts`
- [ ] `services/backend`: db client (Kysely + `kysely-codegen` types from the local DB)
- [ ] `poll_project` job function (plain async function, runnable from a CLI script)
- [ ] Event → attack class → route match → upsert findings
- [ ] Tests: classifier, matcher, idempotent inserts (re-running a poll creates no duplicates)

## M2 — Analyze locally
Goal: a CLI that analyzes one finding against a local checkout of the demo target repo and prints the verdict.
- [ ] Route discovery for **Express** (v1 only supports Express; FastAPI next). Static parse of `app.get/post/...` and `router.*` calls to collect `{method, pattern, file, line}`
- [ ] `packages/analyzer`: LLM client wrapper (provider interface + Anthropic implementation), forced tool call `submit_verdict`
- [ ] Verdict validation + evidence line checks + injection heuristic
- [ ] Build the demo target repo (see SETUP §6). The vulnerable route must come back `likely_exposed` and the safe routes `likely_handled`
- [ ] An eval script: run against the demo repo's routes 5 times, report verdict stability

## M3 — API + GitHub App
- [ ] Fastify API with Clerk JWT verification and the `requireProject` helper
- [ ] All endpoints in `ARCHITECTURE.md`, with zod-validated input/output from `packages/shared`
- [ ] KMS encrypt/decrypt for CF tokens (locally: a dev-only AES key behind the same interface. **It must refuse to run when NODE_ENV=production**)
- [ ] GitHub App: setup redirect, webhook with HMAC verification, installation tokens, fetch file contents at a SHA
- [ ] Two-user isolation tests for every project route

## M4 — Web dashboard
- [ ] Next.js App Router + Clerk + Tailwind
- [ ] Clerk setup: run docs/prompts/clerk-setup.md from inside apps/web after the Next.js app exists. Skip checklist item 1 (plugin/MCP install).
- [ ] Onboarding: connect Cloudflare (zone id + token, with a "test connection" button), install the GitHub App, pick a repo
- [ ] Findings table (verdict badge, route, attack class, event count, last seen), finding detail (reasoning, evidence with line links to GitHub, sample events)
- [ ] Events explorer with cursor pagination and filters

## M5 — Deploy
- [ ] CDK stack (see SETUP §7 and `infra/CLAUDE.md`): API Lambda + HTTP API, worker Lambda + SQS + DLQ
- [ ] Worker handler with partial batch failures, EventBridge tick + prune schedules, DLQ alarm
- [ ] Verify the GitHub webhook HMAC works through API Gateway (raw body / base64 handling)
- [ ] Vercel deploy
- [ ] Budget alarm verified

## M6 — Notifications
- [ ] One GitHub Issue per `likely_exposed` finding, deduped with a hidden marker; update it on re-analysis; close it when the status is `fixed`
- [ ] Optional Slack webhook
- [ ] Weekly digest

## M7 — Polish for launch
- [ ] Landing page with a demo GIF
- [ ] README with the architecture diagram + threat model summary
- [ ] `PRIVACY.md` (what we store, what goes to the LLM provider, retention)
- [ ] Usage caps surfaced in the UI

## Later (v2+)
- Dynamic replay against a user-provided staging URL (needs SSRF protections first, see THREAT_MODEL T7)
- FastAPI / Next.js route handlers / Django route discovery
- Bring-your-own LLM key, then Stripe
