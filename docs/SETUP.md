# Setup checklist

Everything you need before (and while) building. Tick items off as you go. Items marked **[M#]** can wait until that milestone in `ROADMAP.md`.

## 0. Local tools
- [ X ] Node.js 24 LTS (`node -v`)
- [ X ] pnpm (`corepack enable && corepack prepare pnpm@latest --activate`)
- [ X ] Docker Desktop (needed by the Supabase CLI for the local database)
- [ X ] Supabase CLI (`brew install supabase/tap/supabase` or see the Supabase docs)
- [ X ] GitHub CLI `gh` (optional but handy)
- [ ] AWS CLI v2 **[M5]**. AWS CDK is installed per-repo in `infra/` with pnpm during M5 (not globally); run it with `pnpm --filter infra exec cdk ...`
- [ X ] Claude Code

## 1. Accounts
- [ X ] GitHub (you already have one): create the repo `wafgap` (private to start)
- [ X ] Cloudflare: a free account with **one domain you control**. You need a zone that receives real traffic or test traffic. A cheap domain works.
- [ X ] Supabase
- [ ] Clerk
- [ ] Vercel (sign in with GitHub)
- [ ] An LLM provider API key (the code defaults to Anthropic; the interface is provider-agnostic)
- [ X ] AWS **[M5]**: when you create the account, set up **AWS Budgets: $20/month alert** immediately

## 2. Supabase
- [ X ] Create a project (pick the region closest to your AWS region, e.g. `us-east-1` ↔ East US)
- [ X ] **Project Settings → Data API → turn it off** (we never use the auto-generated REST API)
- [ X ] Copy the **transaction pooler** connection string → `DATABASE_URL`
- [ X ] Copy the **direct** (or session pooler) connection string → `DIRECT_DATABASE_URL` (migrations only)
- [ X ] Locally: run `npx supabase init` once in the repo root (it creates `supabase/config.jsonc` and keeps the existing `supabase/migrations/`), then `npx supabase start` for a local DB and `npx supabase db reset` to apply migrations
- [ X ] Link and push to the cloud project when ready: `npx supabase link --project-ref <ref>` then `npx supabase db push` (you run this yourself; Claude Code is denied this command)

## 3. Clerk
- [ X ] Create an application. Enable **GitHub** as a social connection (you can turn off email/password)
- [ X ] Copy `NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY` and `CLERK_SECRET_KEY`
- [ X ] Note your Clerk **Frontend API URL / issuer**. The backend verifies session JWTs with `@clerk/backend`
- [ ] Add your Vercel domain and `http://localhost:3000` to allowed origins

## 4. GitHub App **[M3]**
Create it at GitHub → Settings → Developer settings → GitHub Apps → New.
- [ ] Name: `wafgap-dev` (create a separate prod app later)
- [ ] Homepage URL: your Vercel URL
- [ ] **Setup URL** (post-install redirect): `https://<api-host>/github/setup`. Tick "Redirect on update"
- [ ] **Webhook URL**: `https://<api-host>/github/webhook`. Generate a random webhook secret → `GITHUB_APP_WEBHOOK_SECRET`
  - For local development, use `smee.io` or `gh webhook forward` to tunnel webhooks
- [ ] Repository permissions:
  - Contents: **Read-only**
  - Metadata: **Read-only** (mandatory)
  - Issues: **Read and write**
- [ ] Subscribe to events: **Installation**, **Installation repositories**
- [ ] "Where can this app be installed?": Any account (or only yours while developing)
- [ ] Generate a private key (.pem) → store it as `GITHUB_APP_PRIVATE_KEY` (newline-escaped). **Never commit the .pem.**
- [ ] Note `GITHUB_APP_ID` and the app slug → `GITHUB_APP_SLUG`

## 5. Cloudflare
- [ ] Add your domain to Cloudflare and confirm the WAF managed rules are on (free plans have the Free Managed Ruleset)
- [ ] Create an API token: **My Profile → API Tokens → Create Custom Token**
  - Permission: **Zone → Analytics → Read**
  - Zone resources: only your test zone
- [ ] Copy the **Zone ID** (domain overview page, right sidebar)
- [ ] Try the query in `packages/cloudflare/src/queries.ts` with curl or GraphiQL. Run the **settings** query first to see your plan's `maxDuration`, `maxPageSize` and `notOlderThan`
- [ ] **Verify the field names** used in `FIREWALL_EVENTS_QUERY` via introspection (see the comments there). Some fields were taken from docs examples and some need confirming

## 6. Demo target app **[M2]**
You need traffic to analyze. Create a separate tiny repo `wafgap-demo-target`:
- [ ] An Express (or FastAPI) app with ~5 routes: some safe (parameterized SQL), and one deliberately vulnerable (string-concatenated SQL in `/api/search?q=`, reflected XSS in `/greet?name=`)
- [ ] Deploy it behind your Cloudflare domain (e.g. Fly.io / Render free tier, or a Cloudflare Tunnel from your laptop)
- [ ] Send yourself test attacks (e.g. `curl "https://demo.yourdomain.com/api/search?q=1'%20OR%201=1--"`). Cloudflare blocks them, and they show up as firewall events
- [ ] **Only attack your own domain.**

## 7. AWS **[M5]**
- [ ] Use region `us-east-1` (or match Supabase)
- [ ] Bootstrap CDK: `cdk bootstrap`
- [ ] The CDK stack (`infra/`) creates: KMS key, SQS queue + DLQ, EventBridge Scheduler, an API Lambda behind an API Gateway HTTP API, a worker Lambda triggered by SQS (no VPC, so no NAT Gateway), Secrets Manager entries, and a budget alarm
- [ ] Add `esbuild` as a dev dependency in `infra/`. CDK's `NodejsFunction` bundles each Lambda with esbuild and falls back to Docker when esbuild isn't installed locally
- [ ] Put secrets in Secrets Manager (not in the CDK code)

## 8. Vercel **[M5]**
- [ ] Import the repo, set the root directory to `apps/web`
- [ ] Env vars: `NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY`, `CLERK_SECRET_KEY`, `NEXT_PUBLIC_API_URL`

## 9. Environment variables
Copy `.env.example` → `.env` (git-ignored) and fill it in as you complete the steps above.
