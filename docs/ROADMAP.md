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
- [x] `packages/cloudflare`: `fetchZoneSettings`, `fetchFirewallEvents` (paged, windowed by `maxDuration`), typed with zod, retries with backoff on 429/5xx
- [x] Verify field names via introspection, then update `queries.ts`
- [x] `services/backend`: db client (Kysely + `kysely-codegen` types from the local DB)
- [x] `poll_project` job function (plain async function, runnable from a CLI script)
- [x] Handle both `firewallCustom` and `firewallManaged` events (schema + classifier)
- [x] Hostname scoping: `projects.hostnames`, filter the Cloudflare query by host, drop off-host events after fetching (`filterEventsByHostnames`; wire it into `poll_project` when that's built)
- [x] Event → attack class → route match → upsert findings
- [x] Tests: classifier, matcher, idempotent inserts (re-running a poll creates no duplicates)

## M2 — Analyze locally
Goal: a CLI that analyzes one finding against a local checkout of the demo target repo and prints the verdict.
- [x] Route discovery for **Express** (v1 only supports Express; FastAPI next). Static parse of `app.get/post/...` and `router.*` calls to collect `{method, pattern, file, line}`
- [x] `packages/analyzer`: LLM client wrapper (provider interface + Anthropic implementation); verdict via structured outputs, no tools (DECISIONS #23)
- [x] Verdict validation + evidence line checks + injection heuristic
- [x] Build the demo target repo (see SETUP §6). The vulnerable route must come back `likely_exposed` and the safe routes `likely_handled`
- [x] An eval script: run against the demo repo's routes 5 times, report verdict stability (`eval:demo`; first run 40/40, all stable)

## M2.5 — Dependency exposure findings
See ARCHITECTURE → Finding types.
- [x] Extract CVE (and GHSA) IDs from managed-rule descriptions (deterministic)
- [x] Query OSV.dev for affected packages and version ranges (`@wafgap/osv`)
- [x] Parse `package-lock.json`, `pnpm-lock.yaml` and `yarn.lock` from the repo, and match installed versions against OSV ranges (`analyzer/src/deps/`)
- [x] Findings schema for this type (`dependency_findings`, filled by `poll_project`; DECISIONS #28)

## M3 — API + GitHub App
- [x] Fastify API with Clerk JWT verification and the `requireProject` helper
- [x] All endpoints in `ARCHITECTURE.md`, with zod-validated input/output from `packages/shared`
- [x] KMS encrypt/decrypt for CF tokens (locally: a dev-only AES key behind the same interface. **It must refuse to run when NODE_ENV=production**)
- [x] GitHub App: setup redirect, webhook with HMAC verification, installation tokens, fetch file contents at a SHA (the setup redirect is replaced by OAuth-verified linking, DECISIONS #33/#34; personal-account installations at first; organization installations for org admins since DECISIONS #51)
- [x] Two-user isolation tests for every project route

## M4 — Web dashboard
- [x] Next.js App Router + Clerk + Tailwind
- [x] Clerk setup: run docs/prompts/clerk-setup.md from inside apps/web after the Next.js app exists; at its checklist answer 'yes to 2 and 3, skip 1' (no Clerk plugin/MCP)
- [x] Onboarding: connect Cloudflare (zone id + token, with a "test connection" button), install the GitHub App, pick a repo
- [x] Hostname field in onboarding (which hostnames of the zone belong to this repo)
- [x] Findings table (verdict badge, route, attack class, event count, last seen), finding detail (reasoning, evidence with line links to GitHub, sample events)
- [x] Events explorer with cursor pagination and filters

## M5 — Deploy
- [x] CDK stack (see SETUP §7 and `infra/CLAUDE.md`): API Lambda + HTTP API, worker Lambda + SQS + DLQ
- [x] Worker handler with partial batch failures, EventBridge tick + prune schedules, DLQ alarm
- [x] Verify the GitHub webhook HMAC works through API Gateway (raw body / base64 handling): `installation.created` from the `wafgap` app returned 204 through Cloudflare → API Gateway (2026-12-16)
- [x] Vercel deploy (`app.wafgap.com`; first live run 2026-12-16: project → poll → finding → `likely_exposed`)
- [x] Budget alarm verified (`wafgap-monthly`, $20, 80% actual / 100% forecast; DLQ alarm email subscription confirmed)

## M6 — Notifications
- [x] One GitHub Issue per `likely_exposed` finding, deduped with a hidden marker; update it on re-analysis; close it when the status is `fixed` (also false positive / ignored, and when re-analysis says not exposed; private repos only, DECISIONS #44)
- [x] Optional Slack webhook: one message per exposure, re-armed when triaged or handled (DECISIONS #45)
- [x] Weekly digest: a comment on one "WAFGap weekly digest" issue per private repo, Mondays (DECISIONS #46). Email digest moves to M7

## M7 — Polish for launch
- [x] Landing page with a demo GIF (a 21 s looping MP4 instead of a GIF: 0.85 MB)
- [x] README with the architecture diagram + threat model summary (Mermaid; also LICENSE: AGPL-3.0-only, SECURITY.md: GitHub private vulnerability reporting)
- [x] Self-serve account deletion (`/account`, `DELETE /me`), needed before PRIVACY.md
- [x] `PRIVACY.md` (what we store, what goes to the LLM provider, retention), also served at `/privacy`
- [x] Usage caps surfaced in the UI (`GET /projects/:id/usage`, "Usage today" on the project page, plain-language reasons for unanalyzed findings)
- [x] Weekly digest by email (Amazon SES: verified domain, leave the sandbox; addresses from Clerk; unsubscribe link). Reaches public-repo users and covers all of a user's projects. On by default; `/account` toggle, one-click unsubscribe (DECISIONS #49)

Launch tasks:
- [x] Clerk production instance (custom domain, production keys in Vercel and Secrets Manager). Live 2026-12-18 on `clerk.wafgap.com`; sign-in paths set in code (DECISIONS #52, SETUP §8d)
- [x] GitHub App `wafgap`: switch installation to "Any account" (org installations link for org admins only, DECISIONS #51; switched 2026-12-17)
- [x] Raise the account's Lambda concurrent executions quota (10 → 1000; Service Quotas, free). Requested 2026-12-17; 1000 since 2026-12-18
- [x] Keyless LLM access: Anthropic Workload Identity Federation from the worker's AWS role, then delete the `wafgap-prod-worker` API key (DECISIONS #50; verified in production 2026-12-17, key deleted)
- [x] Encrypt Slack webhook URLs at rest (KMS, bound to `{ purpose: 'slack-webhook', projectId }`; existing plaintext URLs dropped, owners re-enter them; DECISIONS #53)
- [x] Terms of service (`TERMS.md`, also served at `/terms`; linked from the footer and under sign-up/sign-in) and privacy-policy additions: operator, international users, rights, children, visitor data (DECISIONS #54)
- [x] Nightly database backups to S3, with alarms and a tested restore (DECISIONS #63, SETUP §8 Backups)

## M8 — Next.js route discovery
Goal: a Next.js app's route handlers become findings and get verdicts, like Express routes (DECISIONS #55).
- [x] `packages/analyzer`: `discoverNextRoutes` — App Router `route.{js,ts,…}` files (exported `GET`/`POST`/… functions, consts and `export { x as GET }`) and Pages Router `pages/api/**` (default export → `ALL`). Path from the file path: `[id]` → `:id`, `[...slug]` → `:slug/*`, `[[...slug]]` → `*`; drop `(group)` and `@slot` folders, skip `_private` folders. App roots found from `next.config.*`, so monorepos work. Literal `basePath` applied; anything non-literal is a warning
- [x] One `discoverRoutes` entry point runs Express and Next.js discovery on every repo and tags each route with its framework (no per-project setting)
- [x] `analysisFiles` follows tsconfig `paths` aliases (`@/lib/db`), so the LLM sees the helpers a route handler imports
- [x] The prompt names the route's framework (`express` | `nextjs`; bump `PROMPT_VERSION`), carried on the `analyze_finding` job
- [x] Next.js routes in the demo target repo (one exposed, one handled) and in `eval:demo` (2026-12-18, prompt 2026-12-18.1: 55/55, all 11 cases stable, ≈$1.14)
- [x] Landing FAQ and docs list Next.js as supported
- [x] Tell users when their repo isn't supported: when route discovery finds no routes, a notice on the project page names the framework detected from file names and manifests (`projects.discovery` jsonb) and counts the blocked requests that matched no route in 7 days. Unmatched requests alone never trigger it: scanners make them normal (DECISIONS #57)

## M9 — Paid tier (Stripe)
Goal: Free covers one project; Pro (Stripe subscription) covers ten, with a higher daily analysis cap (DECISIONS #58).
- [x] Migration: Stripe ids, subscription status and `pro_until` on `users`; `stripe_events` for webhook idempotency
- [x] Pure entitlement (`billing/entitlement.ts`): plan from the subscription's own dates; cancellation keeps Pro to the period end; 7-day grace on a failed renewal
- [x] Plan limits: 1 / 10 projects (row-locked on create), per-plan daily analysis cap, projects over the allowance paused (poller + manual scans), computed not stored
- [x] `GET /billing`, `POST /billing/checkout` (hosted Checkout with Managed Payments: Stripe is the merchant of record, DECISIONS #59), `POST /billing/portal` (Customer Portal)
- [x] `POST /stripe/webhook`: signature over the raw bytes first; `checkout.session.completed`, `customer.subscription.updated`/`deleted`, `invoice.payment_failed`; re-read from Stripe under a row lock; event ids recorded; integration tests for duplicates, concurrency, ordering and retries
- [x] `DELETE /me` cancels the subscription (deletes the Stripe customer) first
- [x] Web: plan and billing on `/account`, paused projects and the limit on `/projects` and `/projects/new`, pricing in the FAQ
- [x] Terms (fees, renewal, cancellation, failed payments, downgrade) and privacy policy (Stripe)
- [x] Verify end to end in a Stripe sandbox with `stripe listen` forwarding: checkout, duplicate redelivery, portal cancellation (`cancel_at`), subscription ended, failed renewal on a test clock (past_due, 7-day grace)
- [x] Sandbox: WAFGap Pro product (`txcd_10103001`) + $9/month test price (tax exclusive), Managed Payments on, Portal saved; live price $19/month (DECISIONS #60)
- [ ] On hold, Pro is closed (DECISIONS #67). Production: account activation, Managed Payments, product + price, Portal and dunning settings, webhook endpoint, restricted key (SETUP §8e)

## Later (v2+)
- Dynamic replay against a user-provided staging URL (needs SSRF protections first, see THREAT_MODEL T7)
- FastAPI / Django route discovery
- Annual billing (a second Price on the Pro product); dispute / refund / early-fraud-warning webhooks
- Additional WAF providers, in this order. When this starts, move Cloudflare specifics behind a provider interface first:
  1. AWS WAF: customer-enabled WAF logging + a cross-account read role (`GetSampledRequests` is too limited)
  2. Coraza / ModSecurity: push ingestion (audit logs via HTTPS to a per-project ingest URL)
  3. Azure WAF / Google Cloud Armor: on demand
  4. Fastly / Akamai: only if a customer asks
