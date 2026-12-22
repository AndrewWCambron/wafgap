# Architecture

> Working name: **WAFGap**. Rename freely.

## What the product does

WAFGap answers one question for a team that runs its app behind Cloudflare:

> **Which of my endpoints are only safe because the WAF is in front of them?**

1. Poll the Cloudflare GraphQL Analytics API for WAF events the user's zone blocked.
2. Group events into **findings**: one per (route, HTTP method, attack class). Deterministic code does this, not the LLM.
3. For each new or changed finding, fetch the route handler's source from the user's GitHub repo and ask an LLM whether that code would handle the attack without the WAF.
4. Store a verdict: `likely_exposed`, `likely_handled`, `unclear` or `not_applicable`. Then notify the user with a GitHub Issue (default), a Slack webhook (optional) and a weekly digest.

v1 is **static analysis only** (the LLM reads code). v2 adds **dynamic replay** against a staging URL the user provides. See `ROADMAP.md`.

## System diagram

```
            ┌──────────────────────┐
 Browser ──▶│ Next.js on Vercel    │  Clerk (auth UI + session JWT)
            │ apps/web             │
            └─────────┬────────────┘
                      │ HTTPS + Clerk JWT
                      ▼
            ┌──────────────────────┐
            │ Cloudflare proxy     │  api.wafgap.com (WAF in front of our own API)
            └─────────┬────────────┘
                      ▼
            ┌──────────────────────┐
            │ API Gateway HTTP API │  (custom domain, throttling; no CORS)
            └─────────┬────────────┘
                      ▼
            ┌──────────────────────┐      ┌───────────────────────────┐
            │ API Lambda (Fastify) │─────▶│ Supabase Postgres         │
            │ services/backend     │      │ (transaction pooler,      │
            └─────────┬────────────┘      │  server-only)             │
                      │ enqueue scans     └───────────────────────────┘
                      ▼                                ▲
 EventBridge ──tick──▶ SQS queue ──▶ Worker Lambda ────┘
 Scheduler            (+ DLQ)        (max 5 concurrent; also enqueues fan-out jobs)
 (15 min tick,                        │
  daily prune,                        ├──▶ Cloudflare GraphQL API (firewall events)
  weekly digest)                      ├──▶ GitHub App API (read code, open issues, digest comments)
                                      ├──▶ Claude API (verdicts; keyless via AWS STS, DECISIONS #50)
                                      ├──▶ OSV.dev (vulnerability ranges)
                                      ├──▶ Amazon SES + Clerk API (weekly email; address read at send time)
                                      └ ─▶ Slack webhook (optional)

 GitHub webhooks arrive at api.wafgap.com too: Cloudflare → API Gateway → API Lambda (HMAC-verified).
 The API Lambda also calls GitHub (installation linking, repo access check on POST /projects) and
 Cloudflare GraphQL (token check on POST /projects and /cloudflare/check).
 No VPC and no NAT: Lambdas reach the internet directly.
 AWS KMS: the API encrypts and only the worker decrypts Cloudflare API tokens (direct Encrypt/Decrypt, project-bound encryption context; DECISIONS #31).
 AWS Secrets Manager: one JSON secret (DB URL, GitHub App private key, webhook, client and state secrets, Clerk secret, email unsubscribe secret; LLM key only without keyless access), read once per Lambda instance (DECISIONS #41).
```

## Components

| Component | Where | Responsibility |
|---|---|---|
| `apps/web` | Vercel | Dashboard, onboarding (connect Cloudflare + install GitHub App), findings list. **Never touches the database or secrets directly.** Calls the API **only from the Next.js server** (server components, route handlers, server actions) with the Clerk session token; the browser never calls the API, so the API needs no CORS (DECISIONS #36). Strict CSP with a per-request nonce (Clerk's middleware). |
| `services/backend` (api) | AWS Lambda + API Gateway HTTP API at `api.wafgap.com` | REST API (Fastify via `@fastify/aws-lambda`). Verifies Clerk JWTs, enforces project ownership, encrypts tokens via KMS, enqueues scans. |
| `services/backend` (worker) | AWS Lambda, SQS-triggered | Processes SQS jobs: `tick`, `poll_project`, `analyze_finding`, `notify_finding`, `check_dependencies`, `prune`, `digest`, `digest_project`, `digest_email`. The SQS event source's max concurrency (5) bounds DB connections and LLM spend rate. |
| `packages/cloudflare` | library | GraphQL queries, pagination, response schemas. |
| `packages/osv` | library | OSV.dev client: vulnerability ID → affected packages and version ranges (aliases one hop), in-memory cache. |
| `packages/analyzer` | library | Attack classification, Express and Next.js route discovery, route matching, sanitization, LLM prompt building, verdict validation, lockfile parsing. Pure functions where possible. |
| `packages/shared` | library | Zod schemas and types shared by web and backend (API contracts, verdict schema). |
| `supabase/migrations` | SQL | **Source of truth** for the database schema. |
| `infra` | AWS CDK (TypeScript) | Lambdas, HTTP API, SQS + DLQ, EventBridge Scheduler, KMS key, Secrets, SES (email digest), IAM, DLQ alarm, budget. |

## Domains and self-scan

The API is exposed at `api.wafgap.com`: an API Gateway HTTP API custom domain, with the DNS record **proxied through Cloudflare**. WAFGap's own API is therefore protected by Cloudflare's WAF, and WAFGap can scan itself (its own zone linked to its own repo). The dashboard is `app.wafgap.com` on Vercel (DNS only, not proxied). Full subdomain list: `SETUP.md` → Domains.

## Event sources

WAFGap ingests two kinds of Cloudflare firewall events:

| `source` | What it is | `description` |
|---|---|---|
| `firewallManaged` | Cloudflare Managed Rules (on free plans, the Free Managed Ruleset) | Cloudflare's rule description, often naming a CVE (e.g. Log4j) |
| `firewallCustom` | The user's own WAF custom rules | **The user's rule name** (e.g. `SQLi - test rule`) |

Free-plan users mostly see managed-rule CVE events: the Free Managed Ruleset targets high-profile CVEs and doesn't block generic SQLi/XSS probes. Custom rules are how users (and our test setup) get generic attack-class events. The classifier treats both the same way: it reads `description` plus request metadata.

## Finding types

1. **Code exposure** (current design): route × method × attack class. The LLM reads the route handler's code and judges whether it would handle the attack without the WAF.
2. **Dependency exposure** (M2.5): a managed rule that names a CVE or GHSA ID (`extractVulnIds`) → look up the affected package versions (`@wafgap/osv`: `GET /v1/vulns/{id}`, then its `aliases` one hop, because a CVE record usually carries only git ranges and the package ranges live in its GHSA record; "not found" means closed-source, so no dependency exposure) → compare with the versions in the repo's lockfiles (`parseLockfile`: package-lock v1–v3, pnpm-lock v6/v9, yarn v1 and berry; `findExposures` evaluates OSV ranges with our own semver ordering, npm ecosystem only, and reports the smallest fixed version on the installed release line) → "The WAF is your only protection; upgrade X to Y". Fully deterministic, no LLM. Stored in `dependency_findings`, one row per (project, CVE/GHSA ID), separate from `findings`. `poll_project` creates and counts them from managed-rule events only (custom rule names are user text); an event naming two IDs counts toward both; `rule_ids` records which rules named the ID, and its events are listed with `rule_id = any(rule_ids)`. `summarizeDependencyCheck` turns the OSV lookup + lockfiles into `exposure`: `exposed`, `not_exposed`, `not_in_osv`, `no_npm_packages`, `no_lockfile` or `error`. A finding is re-checked when never checked, when its OSV data is older than 24 h, or when the default branch has a new commit. `check_dependencies` reads the lockfiles from GitHub; locally, `dev:deps --project` runs it on a checkout.

## Job flow

```
tick (every 15 min, from EventBridge)
  └─ for each project where poll_enabled, last_polled_at is 15+ min old and no scan is
     queued or running (oldest first, at most 200 per tick): enqueue poll_project(project_id)

poll_project(project_id)
  1. Decrypt the CF token (KMS). Read zone settings (maxDuration, maxPageSize, notOlderThan).
  2. Page through firewallEventsAdaptive from the cursor (last_event_at) to now minus a 5 min
     ingest lag (Cloudflare analytics arrive late; polling to "now" would skip them),
     within maxDuration-sized windows, filtered to the project's hostnames
     (clientRequestHTTPHost_in), source_in [firewallManaged, firewallCustom] and blocking actions. Stop after a time budget (~3 min, well under the
     5 min Lambda timeout): save the cursor and enqueue another poll_project to continue.
  3. Drop any event whose host isn't one of the project's hostnames (case-insensitive; no host →
     dropped); log the drop count. Defense in depth: a zone covers every subdomain, and an
     off-host event would be matched against the wrong repo's routes.
  4. Classify each event's attack class (deterministic) and match its path to a route
     pattern (deterministic). Unmatched paths are stored (matched_route = null) with no
     finding: counted but not analyzed.
  5. ONE TRANSACTION PER PAGE: insert events (ON CONFLICT DO NOTHING on project_id, request_id,
     match_index) RETURNING the rows actually inserted; aggregate only those into findings
     (event_count += n, first_seen = least, last_seen = greatest); link events to findings;
     advance last_event_at (greatest). Re-fetched boundary rows and replayed jobs change
     nothing; a failed page rolls back whole. Findings past MAX_FINDINGS_PER_PROJECT (100)
     are still created but get verdict 'unclear' + analysis_note 'cap_reached' (THREAT_MODEL T2).
     Each run records a scans row (counts; on failure a redacted error).
     The same transaction upserts dependency_findings from the CVE/GHSA IDs that the inserted
     managed-rule events name (extractVulnIds), with the same counting rules and cap
     (check_note 'cap_reached').
     Routes come from the repo at HEAD of the default branch, read through the GitHub App
     only when a page has events (a quiet project costs no GitHub requests): at most 300
     source files / 8 MB per commit plus up to 20 tsconfig/jsconfig files, cached per commit
     in the instance (DECISIONS #40). discoverRoutes runs Express and Next.js discovery and
     tags each route with its framework (DECISIONS #55, #56). The result is summarized in
     projects.discovery (commit, routes per framework); only when no routes were found, up to
     10 dependency manifests are read and detectFrameworks names the framework for the
     project page's notice (DECISIONS #57). Best effort: never fails the poll.
  6. For the findings this run touched, plus up to 20 leftovers never analyzed (skipped
     while the day's cap was full; only when there is room today), in event-count order: pick the files to send
     (analysisFiles: the handler file, then the local files it imports, relative or through
     tsconfig/jsconfig `paths` aliases such as `@/lib/db`, max 4). Enqueue
     analyze_finding(project, finding, scan, commit, files, framework) unless the finding is capped,
     its route isn't in the repo (noted 'route_not_in_repo', not retried as a leftover), or it was already analyzed with the same files and
     contents (fingerprint). Stop at today's remaining cap.
  7. Notify sweep: up to 10 open likely_exposed findings missing an issue (issues on, GitHub
     configured) or a Slack post (webhook set) that notify hasn't looked at in 24 h →
     notify_finding. Covers a lost enqueue, a channel just turned on, and findings analyzed
     before M6.
     If dependency findings were touched, enqueue check_dependencies(project).

analyze_finding(project_id, finding_id, scan_id, commit_sha, files, framework)
  1. Load the finding through its project (another project's finding id finds nothing).
  2. Read the files at that commit. Handler gone → analysis_note 'handler_not_found'.
     Same fingerprint as the stored analysis → stop (a replay does nothing).
  3. Reserve one analysis: on the scan row and, in the same transaction, on every daily counter
     that applies (`analysis_usage`, DECISIONS #66). Any limit full → nothing is counted, stop.
  4. Build the prompt (the route's framework, sanitized sample events + numbered code; jobs
     queued without a framework are Express). Call the LLM (no tools) with
     structured outputs that return the verdict JSON. Add token usage to the scan row.
  5. Validate the verdict (acceptAnalysis → validateVerdict). On failure: verdict = 'unclear'.
  6. Save the verdict, model, prompt_version, commit SHA and file fingerprint. If issues are
     on or a Slack webhook is set, and the verdict is likely_exposed or the finding already
     has an issue or a Slack post: enqueue notify_finding.

check_dependencies(project_id)
  Read the lockfiles at HEAD; for each dependency finding not checked at this commit (or
  checked 24 h+ ago), look its CVE/GHSA ID up on OSV and record exposed / not exposed with
  the fixed version. 50 per run; more → another job.

notify_finding(project_id, finding_id)          (M6; also queued by PATCH .../findings/:fid)
  Makes the finding's GitHub Issue match it, under an advisory lock per finding:
  - wanted: OPEN while status = open and verdict = likely_exposed; otherwise CLOSED
    (fixed → completed; false_positive / ignored → not planned; re-analysis not exposed →
    completed with a comment). A closed issue reopens when the finding is exposed again.
  - Project issues off → nothing. Public repo → nothing (the issue would publish the
    weakness; DECISIONS #44). Only `issues: write` + `metadata: read`, for that one repo.
  - ONE issue per finding: the stored issue number; if it was lost, an issue labeled
    `wafgap`, opened by our app's bot, whose body STARTS with <!-- wafgap:finding:<id> -->.
  - Body: untrusted text (route, reasoning, fix, notes) only inside fenced code blocks
    (THREAT_MODEL T8). Raw event counts always shown. Updated only when the text changed.
  Then Slack, when the project has a webhook (independent of issues: public repos and issues
  off still get it):
  - ONE post per exposure: posted while open + likely_exposed and slack_notified_at is null;
    when the finding stops being exposed, slack_notified_at is cleared (re-armed) without
    posting, so a later exposure posts again.
  - Message: method, escaped route, attack class, confidence, raw blocked count, links to the
    finding and the issue. No LLM text.
  - Slack refusing the webhook (4xx) is logged with the status only and not retried; the
    daily sweep tries again. 429/5xx and network errors fail the job (SQS retries).

prune (daily)
  Delete attack_events older than 30 days. Findings are kept.

digest (Mondays 14:00 UTC, from EventBridge)                     (M6, DECISIONS #46)
  Enqueue digest_project(project, weekStart) for each project with GitHub issues on and an
  installation that isn't suspended, and digest_email(user, weekStart) for each user with the
  email on and at least one project (when email is configured). weekStart = the Monday of the
  week that just ended.

digest_project(project_id, week_start)
  Under a per-project advisory lock. Dropped if delivered after the next Monday; nothing if the
  week was already posted (projects.digest_last_week). Quiet week (no blocked requests, no new
  findings, nothing open and exposed) → nothing posted. Private repos only.
  Find the digest issue (projects.digest_issue_number, else a `wafgap`-labeled issue opened by
  our bot whose body STARTS with <!-- wafgap:digest:<project id> -->; reopen it if closed), or
  create "WAFGap weekly digest". Then comment the week's numbers: blocked requests, new
  findings by verdict, open + likely_exposed (top 10 by blocked count, routes in a code
  block), totals by status, analyses run, failed polls. GitHub emails the comment to watchers.

digest_email(user_id, week_start)                                 (M7, DECISIONS #49)
  Under a per-user advisory lock. Dropped if stale; nothing if users.email_digest_last_week is
  this week or the email is off. Stats per project (same as digest_project); every project
  quiet → nothing sent. Address from Clerk (primary, verified), never stored. One SES email
  (text + HTML, List-Unsubscribe one-click headers), then the week is recorded in the same
  transaction: a failed send rolls back and SQS retries; a permanent SES refusal is recorded.
```

## Key design rules

- **Findings, not events, drive LLM calls.** Attackers control event volume. If analysis ran per event, anyone could run up our LLM bill. One finding yields one analysis, re-run only when the code changes, with a per-project daily cap.
- **Deterministic code does the gating; the LLM only judges.** Route matching and attack classification never depend on LLM output. An LLM verdict can never hide an event: raw counts are always shown.
- **Attack data is untrusted input to the LLM.** See `THREAT_MODEL.md`.
- **No client IPs are stored.** We don't request `clientIP` from Cloudflare at all.
- **Request bodies are usually unavailable.** WAF payload logging is Enterprise-only and encrypted. v1 works from metadata: path, query, method, rule description and source. Treat any payload as a bonus.

## Pagination (our API)

Cursor-based on `(occurred_at DESC, id DESC)` for events, `(last_seen DESC, id DESC)` for findings and dependency findings, `(created_at DESC, id DESC)` for scans. The cursor is an opaque base64url JSON whose timestamp is Postgres's own text form (microseconds; a JS `Date` would truncate to milliseconds and skip rows). `limit` 1–100, default 50. Never use OFFSET.

## API surface (v1)

```
GET    /health
GET    /me
DELETE /me                               delete the caller's account: cascades to every project, token, event, finding (M7)
GET    /me/settings                      { emailDigest } (M7)
PATCH  /me/settings                      { emailDigest: boolean }
POST   /email/unsubscribe?u&t            public; one-click unsubscribe, authorized by the link's HMAC token only (T9)
POST   /projects                         { name, githubRepo, hostnames, provider: 'cloudflare', cloudflare: { zoneId, apiToken } }
GET    /projects
GET    /projects/:id
PATCH  /projects/:id                     { name?, pollEnabled?, githubIssuesEnabled?, slackWebhookUrl? }
DELETE /projects/:id                     deletes the encrypted token, events and findings
POST   /projects/:id/scans               manual scan → 202 (429: one at a time, 1 per 10 min)
GET    /projects/:id/scans?cursor&limit
GET    /projects/:id/usage               today's analyses vs the project limit, findings vs the findings limit (counts only)
GET    /projects/:id/coverage            last route-discovery summary (routes per framework; frameworks detected when none) + blocked requests in 7 days that matched no route (M8)
GET    /projects/:id/events?cursor&limit&path&attackClass&since&until (?findingId= for one finding's events)
GET    /projects/:id/findings?cursor&limit&verdict&status&path
GET    /projects/:id/findings/:fid       one finding (404 if not in the user's project)
PATCH  /projects/:id/findings/:fid       { status: 'open'|'fixed'|'false_positive'|'ignored' }  (queues notify_finding)
GET    /projects/:id/dependency-findings?cursor&limit&exposure&status
PATCH  /projects/:id/dependency-findings/:fid   { status }
POST   /cloudflare/check                 { zoneId, apiToken } → { ok: true } or the same 400s as POST /projects; stores nothing; 10/min per user
POST   /github/webhook                   GitHub App webhook (installation events), HMAC verified; public
POST   /github/authorize-url             { url }: GitHub sign-in with a signed, user-bound state + PKCE
POST   /github/installations             { code, state } → { linked, skipped, truncated }
GET    /github/installations             the user's linked installations
GET    /github/installations/:id/repositories   repo picker (installation must be the user's)
```

**Linking an installation (DECISIONS #33, #34, #51).** GitHub warns that the `installation_id` on the post-install redirect can be spoofed, so nothing is linked from it. After installing, GitHub sends the user to the web app's Setup URL page (`/github/setup`), which ignores the id and asks the API for `POST /github/authorize-url`: GitHub's standard web sign-in with a `state` (HMAC-signed `{ userId, nonce, exp: 10 min }`) and an S256 PKCE challenge whose verifier is derived from the nonce with the server secret (stateless). GitHub returns to `/github/callback`; the page POSTs `{ code, state }` with the Clerk session. The API checks the state (signature in constant time, expiry, same user) **before any GitHub call**, exchanges the code (client secret + verifier + redirect URI), and reads `GET /user` and `GET /user/installations`. It links an installation on **the user's own GitHub account, matched by numeric account id** (logins can be renamed), and an **organization's installation only if the user is an active admin of that organization**: `GET /user/memberships/orgs/{login}` with the user token must return `state: active`, `role: admin` and the installation's numeric org id (needs the app's organization Members: read permission). `/user/installations` also lists org installations a plain member can merely see, so members, pending invitees and billing managers are skipped (`not_org_admin`), as are 404s and 403s (e.g. SAML SSO). At most 25 organizations are checked per request (the response is then `truncated`). An installation linked to another WAFGap user is never taken over. The user token is used for that one request and is never stored, logged or returned. `GET /github/installations/:id/repositories` loads the installation scoped to the user (404 otherwise) and lists repos with an installation token limited to `metadata: read`. Without all five linking variables these routes are not registered (required in production). Locally, `dev:github --link` can still link an installation directly.

**GitHub client (`services/backend/src/github/`).** RS256 app JWT (`iss` = client ID, `iat` 60 s back, `exp` 9 min) → installation tokens scoped to **one repo and the permission the call needs** (`contents: read`), cached in memory until 5 min before expiry, never logged or put in payloads → `getInstallation`, `getHeadSha`, `getTree` (recursive, blobs only, unsafe paths dropped, truncation passed on) and `getFileAtRef` (raw, UTF-8 only, capped at the discovery file size). Repo names, branches, SHAs and paths are validated before any request and encoded per segment. Pinned `X-GitHub-Api-Version: 2026-03-10`. Errors carry an operation name and status only.

**Webhook.** Fastify hands the route the raw bytes (1 MB limit); the HMAC-SHA256 is checked in constant time before anything is parsed. `installation` `suspend`/`deleted` set `github_installations.suspended_at`, `unsuspend` clears it; nothing is deleted (an uninstall must not wipe a user's findings; deleting is `DELETE /projects/:id`). Other events are acknowledged and ignored. Without `GITHUB_APP_WEBHOOK_SECRET` the route is not registered (required in production).

Request and response schemas live in `packages/shared/src/api.ts`; handlers parse every response through them, so no column leaks by accident. Responses never include the credential columns or the raw Cloudflare node. **The Slack webhook URL is write-only**: anyone holding it can post to the channel, so responses only carry `slackWebhookConfigured`, and it is stored KMS-encrypted like the Cloudflare token (DECISIONS #53). **Event paths, queries, user agents and rule descriptions are attacker-controlled**: the API returns them as plain JSON strings, and the dashboard must render them as text, never as HTML.

**`POST /projects`** (body: the line above plus `githubInstallationId`; a strict union on `provider`). Checks, cheapest first, before anything is written: the per-user limit (1 on Free, 10 on Pro; DECISIONS #35, #58), the installation is the user's and not suspended (404 / 400), the installation can access the repo (`GET /repos/{repo}` with a token limited to that repo and `metadata: read`; the default branch is stored from it), and the Cloudflare token can read the zone's firewall analytics (the zone-settings query: a rejected token, an unreadable zone and a plan without firewall analytics are separate 400s; Cloudflare outages are 502). Then the project id is generated, the token is encrypted bound to it, and the row is inserted with the user row locked (limit) and the unique key (duplicate → 409). Then the first scan is queued, as `POST /projects/:id/scans` does; if that fails the project is still created and the next tick polls it. The token goes only to Cloudflare and the cipher. **Limit:** an analytics-only token can't list the zone's hostnames, so hostnames aren't verified against the zone; a token only reads zones its owner controls, and ingest drops other hosts, so a typo only means no events.

**Billing (M9, DECISIONS #58).** `GET /billing` → the caller's plan (`pro_until > now`), subscription status, project count/limit, paused project ids and both plans' limits. `POST /billing/checkout` creates the user's Stripe customer if needed (user row locked; Stripe idempotency key) and returns a hosted Checkout URL (subscription mode, Managed Payments: Stripe as Link is the merchant of record and handles tax, DECISIONS #59); 409 if a subscription already exists (active or with a failed payment). `POST /billing/portal` → a Customer Portal URL (404 without a customer). Both are limited to 10 per minute per user, and the response URLs must be on Stripe's hosts. `POST /stripe/webhook` is public: the raw bytes (512 KB limit) are verified against `Stripe-Signature` first; the four handled events (`checkout.session.completed` in subscription mode, `customer.subscription.updated`/`deleted`, `invoice.payment_failed`) each trigger, in one transaction with the user row locked, a re-read of all the customer's subscriptions, the derived state (`subscription_status`, `current_period_end`, `cancel_at_period_end`, `pro_until`) and the event id in `stripe_events`. A seen event id is a no-op; any failure is a 5xx and Stripe redelivers. Other events, and unknown customers, are acknowledged. Entitlement: active/trialing → period end (+2 days unless cancelling); past_due → 7 days from the unpaid period's start; else Free. The plan sets the project limit, the per-project analysis cap (`analysisRoom`, `reserveAnalysis`, `GET .../usage`), and which projects poll: the scheduler only picks each user's oldest N projects (`withinAllowance`), and manual scans of paused projects are 409. Without `STRIPE_PRICE_ID` Pro is closed to new subscribers (DECISIONS #67, the current setting): no checkout route, and the web app doesn't mention plans, but the portal, webhook and account deletion keep working. Without the Stripe keys the routes other than `GET /billing` aren't registered and everyone is on Free. The worker never calls Stripe.

**`POST /projects/:id/scans`** → 202 with a `queued` manual scan, and enqueues `poll_project { projectId, scanId }` (ids only). 429 with `Retry-After` while a scan is queued or running (one stuck for over 15 min stops counting) or within 10 min of the last manual scan; the check and insert run with the project row locked. `poll_project` claims the scan (`queued` → `running`) or does nothing. The queue is a `JobQueue` interface: SQS in production; `dev:api` runs jobs in-process (routes are read from GitHub when the GitHub App variables are set).

`provider` + a provider-specific object: the body is a discriminated union on `provider` (only `cloudflare` today), so another WAF can be added without breaking clients (DECISIONS #29). In the DB, `projects.provider`, `credential_ciphertext`/`credential_key_id` and `attack_events.request_id` are provider-neutral; `cf_zone_id` stays Cloudflare-specific.

`hostnames`: 1–20 hostnames of the zone that belong to this repo (e.g. `["demo.wafgap.com"]`). The API lowercases them and rejects schemes, paths, ports and wildcards; the DB enforces the same with CHECK constraints.

Every `/projects/:id/**` handler must check that the project belongs to the authenticated user. Return 404, not 403, for other users' projects.
