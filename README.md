# WAFGap

**Find the endpoints that are only safe because your WAF is in front of them.**

WAFGap reads the attacks Cloudflare's WAF blocked on your site, finds the route each one targeted in your GitHub repo, and checks whether your code would have handled the attack on its own. You get a short list of findings: *likely exposed*, *likely handled*, *unclear* or *not applicable*, with the lines of code that matter, a GitHub issue for each exposed endpoint, and a weekly digest.

**Why:** about half of surveyed organizations rely on a WAF to cover known flaws: 14% use it instead of patching and 36% as a temporary safeguard ([Dark Reading, 2022](https://www.darkreading.com/cyberattacks-data-breaches/half-of-orgs-use-web-application-firewalls-to-paper-over-flaws)). A WAF rule can be bypassed, changed or skipped. WAFGap shows which endpoints depend on it, so you can fix the code behind them.

**Try it:** [see example findings](https://app.wafgap.com/demo) without signing up, or connect your own app at [app.wafgap.com](https://app.wafgap.com). Today it supports **Express and Next.js apps behind Cloudflare, with the code on GitHub**.

[![Demo: a likely exposed SQL injection finding, its analysis, the GitHub issue WAFGap opened, and the issue closing when the finding is marked fixed](apps/web/public/demo-poster.png)](apps/web/public/demo.mp4)

*21-second demo: click the image to play it.*

## How it works

1. **Read blocked attacks.** Every 15 minutes, WAFGap polls Cloudflare's firewall events through the GraphQL Analytics API: path, query, method, rule and attack type. It never requests client IPs, and request bodies aren't in these events.
2. **Group them by route.** Events are matched to the Express routes and Next.js route handlers found in your repo (parsed statically, never executed) and grouped into **findings**: route × method × attack class. This is plain code, so counts are exact and an attacker can't steer it.
3. **Review the code once.** For each finding, an LLM reads the handler file and up to three local files it imports, plus sanitized attack metadata, and returns a schema-checked verdict with reasoning, a suggested fix and code references. It re-runs only when those files change, within daily caps.
4. **Tell you.** One GitHub issue per likely exposed finding (private repos only), closed or reopened as you triage it in the dashboard. Also an optional Slack message and a weekly digest comment. Raw blocked counts are always shown next to the verdict.

WAFGap also reads managed WAF rules that name a CVE or GHSA, and checks the versions in your lockfiles against [OSV.dev](https://osv.dev) (*dependency exposure*).

## Architecture

```mermaid
flowchart LR
  user([Browser]) -->|HTTPS| web["Next.js dashboard<br/>Vercel"]
  user & web -.->|"sign-in, account deletion"| clerk["Clerk"]
  web -->|"server-side only, Clerk JWT"| cf["Cloudflare proxy + WAF<br/>api.wafgap.com"]
  gh_hook([GitHub webhooks]) -->|HMAC-verified| cf
  cf --> apigw["API Gateway<br/>HTTP API"]
  apigw --> api["API Lambda<br/>Fastify"]
  api --> db[("Supabase Postgres<br/>transaction pooler")]
  api -->|enqueue| sqs[["SQS queue + DLQ"]]
  sched["EventBridge Scheduler<br/>15 min · daily · weekly"] --> sqs
  sqs --> worker["Worker Lambda<br/>max 5 concurrent"]
  worker -->|"fan-out jobs"| sqs
  worker --> db
  api -->|"token check"| cfgql["Cloudflare GraphQL API"]
  worker -->|firewall events| cfgql
  api -->|"link installs, check repo"| ghapi["GitHub API<br/>(GitHub App)"]
  worker -->|"read code, open issues"| ghapi
  worker -->|"one call per finding"| llm["Claude API<br/>keyless: AWS STS identity"]
  worker -->|vulnerability ranges| osv["OSV.dev"]
  worker -->|"weekly email"| ses["Amazon SES"]
  worker -->|"digest address, at send time"| clerk
  worker -.->|optional| slack["Slack webhook"]
  api & worker -.-> kms["AWS KMS<br/>API encrypts · worker decrypts"]
  api & worker -.-> sm["Secrets Manager"]
```

| Part | Folder | What it does |
|---|---|---|
| Dashboard | [`apps/web`](apps/web) | Next.js (App Router) on Vercel with Clerk. Calls the API only from the server; never touches the database or secrets. |
| API and worker | [`services/backend`](services/backend) | Fastify API and an SQS-triggered worker, two AWS Lambda handlers in one package. Jobs: `tick`, `poll_project`, `analyze_finding`, `notify_finding`, `check_dependencies`, `digest`, `digest_project`, `digest_email`, `prune`. |
| Analyzer | [`packages/analyzer`](packages/analyzer) | Pure, no I/O: attack classification, Express and Next.js route discovery, route matching, the injection heuristic, prompt building and verdict validation. |
| Cloudflare client | [`packages/cloudflare`](packages/cloudflare) | GraphQL queries, pagination and response schemas. |
| OSV client | [`packages/osv`](packages/osv) | Vulnerability ID → affected packages and version ranges. |
| Shared schemas | [`packages/shared`](packages/shared) | zod schemas for the API contract and the verdict, used by web and backend. |
| Database | [`supabase/migrations`](supabase/migrations) | SQL migrations: the schema's source of truth. |
| Infrastructure | [`infra`](infra) | AWS CDK: Lambdas, HTTP API, SQS, schedules, KMS, Secrets Manager, SES, alarms and a budget. Serverless only, near-zero idle cost. |

More: [Architecture](docs/ARCHITECTURE.md) · [Decisions](docs/DECISIONS.md) (each with the alternatives considered)

## Security

WAFGap holds Cloudflare tokens and reads customers' source code, so it's a target itself. The full [threat model](docs/THREAT_MODEL.md) covers assets, threats and mitigations; in short:

| Threat | Main defences |
|---|---|
| **T1 Prompt injection** through attack payloads | Attack data and repo code reach the LLM only inside nonce-delimited blocks built by one function. The LLM has **no tools**; its answer comes back through structured outputs and is validated against a schema. An injection heuristic flags suspicious inputs in the verdict. |
| **T2 Cost exhaustion** | LLM calls are per finding, never per event, with per-project and global daily caps. Findings per project are capped, and re-analysis happens only when the code changes. |
| **T3 Cross-tenant access** | Every project route loads the project through one ownership check and returns 404 otherwise. Jobs carry IDs and every query is scoped by project. Each route has a two-user isolation test. |
| **T4 Credential leakage** | Cloudflare tokens are encrypted with AWS KMS, bound to their project, and decrypted only inside the job that needs them. They're never logged, returned or put in a job message. |
| **T5 Webhook spoofing** | GitHub webhooks are verified with HMAC, in constant time, over the raw body before parsing. |
| **T6 Malicious repository content** | Repo code is parsed statically and never executed. Paths and sizes are validated and capped, and the code gets the same untrusted handling as T1. |
| **T7 SSRF** | The only user-supplied outbound URL is the Slack webhook, limited to `hooks.slack.com`, with redirects refused. |
| **T8 GitHub Issues as an output** | Issues are only opened in private repos. Untrusted text appears only inside code blocks, so it can't @mention people or render links. Issue ownership requires both our bot as author and a marker at the start of the body. |

Also: client IPs are never requested or stored, request bodies aren't available, and events are deleted after 30 days. Plain code makes every gating decision (matching, classification, caps, dedupe); the LLM only judges, and its verdict never hides raw counts.

**Found a vulnerability?** Please report it privately: see [SECURITY.md](SECURITY.md). What we store and for how long: [PRIVACY.md](PRIVACY.md). Terms for the hosted service: [TERMS.md](TERMS.md).

## Development

Requirements: Node.js 22 or newer (24 LTS recommended), pnpm 10, and Docker for the local database.

```bash
pnpm install
pnpm db:start                                  # local Supabase (Docker)
pnpm typecheck && pnpm lint && pnpm test       # backend tests use the local DB
pnpm --filter @wafgap/backend dev:api          # API on :4000, runs jobs in-process
pnpm --filter @wafgap/web dev                  # dashboard on :3000
```

First-time setup (Clerk, a GitHub App, a Cloudflare token, the LLM key) and deploying to AWS and Vercel: [docs/SETUP.md](docs/SETUP.md). Tests use `node:test`. Conventions and the security rules contributors must follow are in [CLAUDE.md](CLAUDE.md).

## Status

Working end to end in production: ingest, analysis for Express and Next.js apps (with a notice when a repo's framework isn't supported), dependency exposure, dashboard, GitHub issues, Slack, the weekly digest (GitHub comment and email), usage caps in the UI, the privacy page and self-serve account deletion. Next, after launch: more frameworks (FastAPI, Django), dynamic replay against a staging URL, and more WAF providers. See the [roadmap](docs/ROADMAP.md).

## License

[GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0-only). If you run a modified version of WAFGap as a network service, you must offer its source code to its users.

Copyright © 2026 Andrew Cambron
