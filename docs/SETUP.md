# Setup checklist

Everything you need before (and while) building. Tick items off as you go. Items marked **[M#]** can wait until that milestone in `ROADMAP.md`.

## Domains

The project domain is `wafgap.com`, with DNS on Cloudflare.

| Hostname | What | Milestone |
|---|---|---|
| `test.wafgap.com` | Attack target for test traffic (placeholder origin, see §5) | now |
| `demo.wafgap.com` | Deliberately vulnerable demo app (see §6) | M2 |
| `app.wafgap.com` | Dashboard on Vercel (see §8) | M5 |
| `api.wafgap.com` | API: API Gateway HTTP API custom domain, proxied through Cloudflare | M5 |
| `wafgap.com` | Landing page | M7 |

## 0. Local tools
- [ X ] Node.js 24 LTS (`node -v`)
- [ X ] pnpm (`corepack enable && corepack prepare pnpm@latest --activate`)
- [ X ] Docker Desktop (needed by the Supabase CLI for the local database)
- [ X ] Supabase CLI: comes from the repo's root devDependency (`supabase`), installed by `pnpm install`. Run it as `pnpm exec supabase ...` or through the `pnpm db:*` scripts. No brew or global install needed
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
- [ X ] Create a project (pick the region closest to your AWS region, e.g. `us-east-1` ↔ East US). On the creation form:
  - **"Enable Data API": unchecked** (we never use the auto-generated REST API; see DECISIONS #9)
  - **"Automatically expose new tables": unchecked**
  - Automatic RLS: **on**, if offered
  - Already created it with the Data API on? **Project Settings → Data API → turn it off**
- [ X ] Note the cloud connection strings, but **keep them for M5** (don't put them in `.env` yet):
  - **Transaction pooler** → the M5 value of `DATABASE_URL` (IPv4, serverless-friendly; no prepared statements). No `sslmode` needed: the backend always verifies TLS for a remote database and ignores TLS settings in the URL (DECISIONS #62). The host must end in `.pooler.supabase.com`
  - **Session pooler** → `DIRECT_DATABASE_URL` (migrations from your laptop). Don't use the "direct connection" string: it is IPv6-only and fails on many home networks
- [ ] Database settings → SSL configuration: turn on **Enforce SSL**, so Postgres and the pooler refuse plaintext from any client, not just ours
- [ X ] **M1–M4: `DATABASE_URL` in `.env` points at the local database**: `postgresql://postgres:postgres@127.0.0.1:54322/postgres`
- [ X ] Locally: `pnpm exec supabase init` once in the repo root (this CLI version creates `supabase/config.jsonc`, not `config.toml`, and keeps the existing `supabase/migrations/`), then `pnpm db:start` for a local DB and `pnpm db:reset` to apply migrations
- After a reboot, only `pnpm db:start` is needed (Docker Desktop must be running). Local data persists between restarts; `pnpm db:reset` wipes it
- [ ] **[M5] only**: link and push to the cloud project: `pnpm exec supabase link --project-ref <ref>` then `pnpm exec supabase db push --remote`. **`--remote` is required**: this CLI version targets the local database by default. You run this yourself; Claude Code is denied these commands

## 3. Clerk
- [ X ] Create an application. Enable **GitHub** as a social connection (you can turn off email/password)
- [ X ] Copy `NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY` and `CLERK_SECRET_KEY`
- [ X ] Note your Clerk **Frontend API URL / issuer**. The backend verifies session JWTs with `@clerk/backend`
- [ ] **[M3]** In `.env`: `CLERK_JWT_KEY` = the **PEM public key** (Clerk → API keys → Show JWT public key → PEM; one line with `\n` is fine), `CLERK_ISSUER` = the Frontend API URL (`https://….clerk.accounts.dev`), `CLERK_AUTHORIZED_PARTIES=http://localhost:3000`. Then `pnpm --filter @wafgap/backend dev:api` serves the API on `http://127.0.0.1:4000`
- [ ] **[M4]** Web app keys: sign the Clerk CLI in (`pnpm dlx clerk@latest auth login`), then from `apps/web` the keys go to `apps/web/.env.local` (`pnpm dlx clerk@latest env pull` restores them). Add `API_URL=http://127.0.0.1:4000` and `GITHUB_APP_SLUG=<your app slug>` to the same file (see `apps/web/.env.example`). Run `pnpm --filter @wafgap/web dev` (port 3000) with `dev:api` running
- [ ] **[M3]** In `.env`: `DEV_TOKEN_KEY` = the output of `openssl rand -base64 32` (encrypts Cloudflare tokens locally; refused when `NODE_ENV=production`). If your `.env` has an old `KMS_KEY_ID=` line, rename it to `KMS_KEY_ARN=` (leave it empty locally)
- [ ] **[M7]** Clerk → **User & authentication** → turn off **Allow users to delete their accounts** (or **Delete account** under user settings). Account deletion goes through WAFGap's `/account` page, which deletes our data and then the Clerk user; deleting only in Clerk would leave the data behind (DECISIONS #47)
- [ ] Nothing to allow per domain in Clerk for the web app: Clerk's `allowed_origins` (Backend API only, no dashboard page) is for browser extensions, Electron and Capacitor. The origin check that matters is ours: the API only accepts sessions whose `azp` is in `CLERK_AUTHORIZED_PARTIES` (`clerk.authorizedParties` in `infra/deploy.config.json` when deployed)

## 4. GitHub App **[M3]**
Create it at GitHub → Settings → Developer settings → GitHub Apps → New.
- [ ] Name: `wafgap-dev` (the production app `wafgap` is §8a)
- [ ] Homepage URL: `https://app.wafgap.com`
- [ ] **Callback URL**: `http://localhost:3000/github/callback` (the web app page, M4; add the prod URL later). Leave **Request user authorization (OAuth) during installation** OFF and "Expire user authorization tokens" ON
- [ ] **Setup URL**: `http://localhost:3000/github/setup`; tick **Redirect on update**. The page ignores the `installation_id` GitHub adds (spoofable) and starts GitHub sign-in (DECISIONS #34)
- [ ] **Webhook URL**: `https://api-dev.<your domain>/github/webhook` for the dev app; `https://api.wafgap.com/github/webhook` for prod. Secret: `openssl rand -hex 32` → `GITHUB_APP_WEBHOOK_SECRET`. Content type JSON
  - Dev: add `api-dev.<your domain>` → `http://localhost:4000` to your Cloudflare Tunnel. Webhooks arrive only while `dev:api` runs; GitHub's app settings → Advanced lets you redeliver
- [ ] Repository permissions:
  - Contents: **Read-only**
  - Metadata: **Read-only** (mandatory)
  - Issues: **Read and write**
- [ ] Organization permissions: Members: **Read-only** (to check that whoever links an organization's installation is an admin of it; DECISIONS #51)
- [ ] Subscribe to events: **Installation**, **Installation repositories**
- [ ] "Where can this app be installed?": Any account (or only yours while developing). Organization installations link only for an admin of the org (DECISIONS #51)
- [ ] Generate a private key (.pem) → store it as `GITHUB_APP_PRIVATE_KEY` (newline-escaped). **Never commit the .pem.**
- [ ] Note the **Client ID** → `GITHUB_APP_CLIENT_ID` (the JWT issuer) and the app slug → `GITHUB_APP_SLUG`
- [ ] Generate a **client secret** → `GITHUB_APP_CLIENT_SECRET`. Then `openssl rand -base64 32` → `GITHUB_STATE_SECRET`, and `GITHUB_OAUTH_REDIRECT_URL=http://localhost:3000/github/callback`. Set all of these or none (the linking routes stay off)
- [ ] Install the app on the demo repo only, note the installation id from the URL (`/settings/installations/<id>`), then check it: `pnpm --filter @wafgap/backend dev:github -- --installation <id> --repo <owner/name> --file package.json [--link]`

## 5. Cloudflare
- [ ] Add your domain to Cloudflare and confirm the WAF managed rules are on (free plans have the Free Managed Ruleset)
- [ ] Create an API token: **My Profile → API Tokens → Create Custom Token** (an account-owned token from **Manage Account → API Tokens** works too)
  - **Custom token**, not the "Read all resources" template
  - Single permission: **Zone → Analytics → Read**. Don't add Zone Logs or Zone Observability
  - Zone resources: **Specific zone** → your test zone only
  - Client IP address filtering: none
  - TTL: 90 days or 1 year (put the expiry date in your calendar)
  - Store it as `CF_TEST_API_TOKEN` in `.env`
- [ ] Copy the **Zone ID** (domain overview page, right sidebar) → `CF_TEST_ZONE_ID`
- [ ] Test target: add a **proxied** (orange cloud) `A` record `test` → `192.0.2.1`. That IP is a reserved documentation address, so the origin never answers: requests that pass the WAF return **522**, and that's fine. We only care about the blocked ones
- [ ] Know what the free Managed Ruleset blocks:
  - It does **not** block simple SQLi/XSS/path probes; those return 522 (they reached the dead origin)
  - It **does** block a Log4Shell header:
    ```bash
    curl -s -o /dev/null -w '%{http_code}\n' -H 'User-Agent: ${jndi:ldap://x.wafgap.com/a}' https://test.wafgap.com/
    # 403
    ```
- [ ] For SQLi/XSS/scanner test data, add **WAF custom rules** (Security → WAF → Custom rules; the free plan allows 5), action **Block**. **Use these exact names**: the rule name becomes the event description, and the attack classifier reads it.
  - `SQLi - test rule`
    ```
    http.host in {"test.wafgap.com" "demo.wafgap.com"} and (lower(url_decode(http.request.uri.query)) contains "or 1=1" or lower(url_decode(http.request.uri.query)) contains "union select")
    ```
  - `XSS - test rule`
    ```
    http.host in {"test.wafgap.com" "demo.wafgap.com"} and lower(url_decode(http.request.uri.query)) contains "<script"
    ```
  - `Scanner probe - sensitive files`
    ```
    http.host in {"test.wafgap.com" "demo.wafgap.com"} and (http.request.uri.path contains "/.env" or http.request.uri.path contains "/.git" or http.request.uri.path contains "wp-login.php")
    ```
- [ ] Try the query in `packages/cloudflare/src/queries.ts` with curl or GraphiQL. Run the **settings** query first to see your plan's `maxDuration`, `maxPageSize` and `notOlderThan`
- [ ] **Verify the field names** used in `FIREWALL_EVENTS_QUERY` via introspection (see the comments there). Some fields were taken from docs examples and some need confirming

## 6. Demo target app **[M2]**
You need traffic to analyze. The demo app lives in a separate private repo, `AndrewWCambron/wafgap-demo-target` (check it out next to this one):
- [x] An Express app with routes that are deliberately vulnerable (string-concatenated SQL in `/api/search?q=`, reflected XSS in `/greet?name=`) and safe ones (parameterized SQL, allowlist, HTML escaping, path checks). Ground truth: `expected-verdicts.json` in that repo
- [x] A Next.js app in `web/` of that repo (M8): `/api/orders?status=` builds SQL by concatenation, `/api/orders/[id]` validates and binds; both import `@/lib/db` through `jsconfig.json`
- [x] Expose it at `demo.wafgap.com` with a **Cloudflare Tunnel** (steps in that repo's README). The app listens on `127.0.0.1` only. **Don't deploy it to Fly.io / Render / similar**: their public `*.fly.dev`-style origin address would let anyone attack the vulnerable routes without passing the WAF
- [x] Send yourself test attacks (e.g. `curl "https://demo.wafgap.com/api/search?q=1'%20OR%201=1--"`). The custom rules from §5 block them, and they show up as firewall events. Pull them in with `dev:poll -- --zone <id> --host demo.wafgap.com --repo <absolute path to wafgap-demo-target>` (the path must be absolute: pnpm runs the script from `services/backend`)
- [ ] **Only attack your own domain.**

## 7. AWS **[M5]**
You run these; Claude never runs `cdk deploy` (infra/CLAUDE.md).
- [ ] Region **`us-east-1`** (next to the Supabase project), set by `region` in `deploy.config.json`, not by your profile. The organization's `AdvancedModeRegionRestriction` SCP used to deny regional services in us-east-1; its `UsEast1Partitional` statement was removed (2026-12-15). It still denies regions other than us-east-1, us-east-2 and us-west-2 (us-west-2 only for SSO and a few others). A new account's Lambda concurrency limit is 10 (raise it in Service Quotas, see Operations). AWS credentials on this machine (`aws login` or `aws configure sso`); `aws sts get-caller-identity` shows the right account
- [ ] `cp infra/deploy.config.example.json infra/deploy.config.json` (git-ignored) and fill it in: alert email, `apiDomain` (`api.wafgap.com`), Clerk JWT public key / issuer / authorized parties (`https://app.wafgap.com`), GitHub App client ID, OAuth redirect URL (`https://app.wafgap.com/github/callback`). No secrets go in this file
- [ ] Bootstrap CDK once: `pnpm --filter infra exec cdk bootstrap aws://<account-id>/us-east-1`
- [ ] Review, then deploy: `pnpm --filter infra exec cdk diff`, then `pnpm --filter infra exec cdk deploy`. The stack creates the KMS key, the jobs queue + DLQ, the tick (15 min), prune (daily) and digest (Mondays 14:00 UTC) schedules, the API Lambda behind an HTTP API, the worker Lambda (SQS, at most 5 at once), one empty secret, 14-day log groups, an SNS alert topic and a $20/month budget. No VPC, nothing billed by the hour (≈ $2/month idle)
- [ ] **During the first deploy** (with `apiDomain` set) it waits on the ACM certificate: in the ACM console, open the pending certificate and add its CNAME record in Cloudflare as **DNS only (grey cloud)**. The deploy continues once ACM sees it (a few minutes)
- [ ] After the deploy: add `api.wafgap.com` in Cloudflare as a **proxied** CNAME to the `ApiDomainTarget` output, so the API sits behind Cloudflare (the execute-api URL is disabled, so this is the only way in). SSL/TLS mode **Full (strict)**
- [ ] Confirm the SNS subscription email AWS sends (DLQ alarm). The budget emails need no confirmation
- [ ] Set the secret's value (the `SecretArn` output). ONE secret, a JSON object with exactly these keys (DECISIONS #41): `DATABASE_URL` (Supabase **transaction pooler** URL), `GITHUB_APP_PRIVATE_KEY` (one line with `\n`), `GITHUB_APP_WEBHOOK_SECRET`, `GITHUB_APP_CLIENT_SECRET`, `GITHUB_STATE_SECRET`, `LLM_API_KEY` (leave it out with keyless access, §8c), and for the email digest (M7, §8b) `CLERK_SECRET_KEY` and `EMAIL_UNSUBSCRIBE_SECRET`. Any other key makes the Lambdas refuse to start. Set it in the console (Secrets Manager → the secret → Retrieve/Edit secret value → Plaintext), never in a file in the repo. The Lambdas read it at start-up (see Operations in §8)
- [ ] Apply the migrations to the cloud Supabase project yourself (Claude never runs `db push`)

## 8. Production GitHub App and Vercel **[M5]**
The deployed stack and the dashboard on `app.wafgap.com` need their own GitHub App: an app has one webhook URL and one setup URL, and `wafgap-dev`'s point at your machine. Users see the app's name when they install it.

**8a. GitHub App `wafgap`.** Create it like §4, with these differences:
- [ ] Name: `wafgap`. Homepage URL: `https://app.wafgap.com`
- [ ] **Callback URL**: `https://app.wafgap.com/github/callback`. OAuth during installation OFF, "Expire user authorization tokens" ON
- [ ] **Setup URL**: `https://app.wafgap.com/github/setup`, **Redirect on update** ticked
- [ ] **Webhook URL**: `https://api.wafgap.com/github/webhook`, a **new** secret (`openssl rand -hex 32`), content type JSON
- [ ] Same permissions (Contents read, Metadata read, Issues read/write, organization Members read) and events (Installation, Installation repositories)
- [ ] Generate a private key and a client secret
- [ ] Update the AWS secret (§7, Secrets Manager → Edit → Plaintext): `GITHUB_APP_PRIVATE_KEY` (one line, `\n`), `GITHUB_APP_WEBHOOK_SECRET`, `GITHUB_APP_CLIENT_SECRET` from this app. `GITHUB_STATE_SECRET` can stay. Delete the downloaded .pem afterwards
- [ ] Put this app's **Client ID** in `infra/deploy.config.json` (`github.appClientId`) and run `AWS_PROFILE=me pnpm --filter infra exec cdk deploy`: the deploy changes the Lambdas' configuration, so new instances start and read the new secret

**Vercel.**
- [ ] **Add New → Project →** import the repo. **Root Directory: `apps/web`** (keep "Include files outside the root directory" on: the app imports `packages/shared`). Vercel detects Next.js and pnpm. Settings → Build → **Node.js 24.x**
- [ ] Environment variables (Production):
  - `NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY`, `CLERK_SECRET_KEY`: the production instance's keys (§8d). Before launch the development keys from `apps/web/.env.local` worked too (up to 100 users)
  - `API_URL=https://api.wafgap.com`. **Server-only, never `NEXT_PUBLIC_`**: the browser never calls the API (DECISIONS #36)
  - `GITHUB_APP_SLUG=wafgap` (the production app's slug)
  - Mark `CLERK_SECRET_KEY` **Sensitive**
- [ ] Deploy. Then Settings → Domains → add `app.wafgap.com`. In Cloudflare add the record Vercel shows (a `CNAME` to Vercel) as **DNS only (grey cloud)**: a proxied record stops Vercel from verifying the domain and issuing its certificate. If you ever proxy it, follow Vercel's reverse-proxy requirements and never use Cloudflare's **Flexible** SSL mode (redirect loops)
- [ ] Nothing to add in Clerk (see §3). The API only accepts sessions whose `azp` is `https://app.wafgap.com` (`clerk.authorizedParties` in `deploy.config.json`), so signing in on `wafgap.vercel.app` works in the browser but the API rejects it. Optionally redirect `wafgap.vercel.app` to `app.wafgap.com` (Settings → Domains → edit → Redirect to Another Domain)

**Smoke test.**
- [ ] `curl -i https://api.wafgap.com/health` → `200 {"ok":true}` with a `cf-ray` header (the request went through Cloudflare)
- [ ] Sign in at `https://app.wafgap.com`, create a project with a real Cloudflare token, connect GitHub (installs `wafgap`, then GitHub sign-in), pick the repo
- [ ] GitHub → the app's settings → **Advanced → Recent Deliveries**: the `installation` delivery shows **200**. That proves the webhook HMAC works through API Gateway and Cloudflare (a wrong secret or a mangled body gives 401)
- [ ] Within 15 minutes the project's page shows a finished scan; the worker's logs (CloudWatch → `Wafgap-WorkerLogs…`) show `poll_project`
- [ ] Confirm the **AWS Notification - Subscription Confirmation** email (DLQ alarm). Billing → Budgets → `wafgap-monthly` shows the $20 limit with alerts at 80% actual and 100% forecast

**Operations.**
- Logs: CloudWatch → Log groups → `Wafgap-ApiLogs…` / `Wafgap-WorkerLogs…` (14 days)
- Changing the secret: the Lambdas read it once per instance start. `cdk deploy` with a change, or any configuration change, starts new instances; an unchanged deploy does not. Otherwise instances are replaced within hours
- A DLQ alarm email: read the worker logs for the failing job, fix it, then redrive the DLQ (SQS console → the DLQ → **Start DLQ redrive**)
- The Lambda concurrency limit of a new account is 10: raise it in Service Quotas (Lambda → Concurrent executions, ask for 1000) before real traffic

**Backups.** A nightly Lambda (04:37 UTC) dumps the database to the private `BackupBucket` (stack output), kept about 14 days (DECISIONS #63). Raw blocked requests are left out. At most a day of changes is lost.
- [ ] `cdk deploy` now also builds a container image: **Docker must be running**
- [ ] Right after the first deploy, make one backup by hand: Lambda → the `BackupFunction` output → **Test** with `{}`. It returns the key and size. Until the first backup succeeds, the `BackupMissing` alarm is on (expect one email)
- Alarm emails: `BackupFailed` (an attempt failed; Lambda retries twice) and `BackupMissing` (no success for about 30 hours). Read the function's logs. After a Supabase major version upgrade, raise `postgresql17` in `infra/backup/Dockerfile` and the image in `restore-backup.ts`
- **Test a restore every few months**, into the local stack or a scratch project.

**Restoring.**
1. If the damage could still be spreading, disable the worker's SQS trigger (Lambda → worker → Configuration → Triggers)
2. S3 → `BackupBucket` → `db/<year>/<month>/<day>/` → download the newest good `.dump` to a private folder. It holds customer data: delete it when you're done
3. Create a **new** Supabase project (§2, same region and Postgres version). Don't push migrations: the backup has the schema and the migration history
4. `RESTORE_DATABASE_URL='<session pooler URL, port 5432>' pnpm --filter @wafgap/backend backup:restore -- --file <path.dump>`. It needs Docker, refuses a database that already has tables, and restores everything or nothing. Start the command with a space to keep the password out of the shell history
5. **Delete accounts that were deleted after the backup:** every `users.clerk_user_id` that no longer exists in Clerk (`delete from users where clerk_user_id in (…)`; the rest cascades). The privacy policy promises this
6. Compare Pro users with Stripe: changes after the backup are missing until that customer's next webhook. Resend the missed events (Stripe → Developers → Events)
7. Point `DATABASE_URL` (transaction pooler) in the AWS secret at the new project, restart the Lambdas, turn the trigger back on, and check the dashboard and a poll. Turn on **Enforce SSL**

Cloudflare tokens and Slack URLs in a backup stay encrypted, and decrypt only with the stack's KMS key: never delete that key.

## 8b. Weekly digest email (Amazon SES) **[M7]**
Without these the email digest stays off; the worker logs `email digest off: not configured` with the missing names.
- [ ] Add `"emailDomain": "wafgap.com"` to `infra/deploy.config.json`, then `cdk diff` and `cdk deploy`. The stack adds an SES domain identity (Easy DKIM, MAIL FROM `mail.wafgap.com`), a configuration set that suppresses bounced and complained addresses, and `ses:SendEmail` for the worker on those two only. No fixed cost: SES bills per email
- [ ] **Deploy before adding the secrets below**: the running code rejects unknown keys in the secret, so the Lambdas would fail to start
- [ ] Cloudflare DNS for wafgap.com, from the stack outputs: the three `EmailDkim1-3` CNAMEs (**DNS only**, grey cloud), the `EmailMailFromMx` MX record and the `EmailMailFromSpf` TXT record (both on `mail.wafgap.com`). They don't touch Email Routing's records on the root domain. Recommended: a TXT record `_dmarc.wafgap.com` = `v=DMARC1; p=none; rua=mailto:privacy@wafgap.com`. The SES console (Identities → wafgap.com) shows "Verified" once DKIM resolves (usually minutes)
- [ ] In the secret, add `CLERK_SECRET_KEY` (the production instance's key; the same value as in Vercel) and `EMAIL_UNSUBSCRIBE_SECRET` (`openssl rand -base64 32`). The Lambdas pick them up on their next cold start: force one with `cdk deploy` again, or wait
- [ ] Request SES production access (SES console → Account dashboard → Request production access; mail type **Transactional**, website `https://app.wafgap.com`). Until AWS approves (usually within a day), SES only delivers to verified addresses: verify your own (SES → Identities → Create identity → Email address) to test
- [ ] Test: send `{"type":"digest"}` to the jobs queue and look for `digest_email` with `outcome: sent` in the worker logs. Then check that Cloudflare's WAF on api.wafgap.com doesn't block the one-click unsubscribe `POST /email/unsubscribe` (Gmail's servers send it): the email's footer link works either way, through the web app

## 8c. Keyless LLM access (Anthropic Workload Identity Federation) **[M7]**
The worker proves its AWS role to Anthropic instead of using `LLM_API_KEY` (DECISIONS #50). The worker's role is always named `wafgap-worker`.
- [ ] AWS console → IAM → **Account settings** → enable **Outbound web identity federation** (free). Copy the **Get Token Issuer URL** (`https://<uuid>.tokens.sts.global.api.aws`)
- [ ] Claude Console → **Workload identity** → **Connect workload** → **AWS**. Issuer: that URL, discovery. Rule: IAM role ARN `arn:aws:iam::<account>:role/wafgap-worker` (exact, no `*`), audience `https://api.anthropic.com` (under Advanced match options), **one** workspace (not "All workspaces"), scope `workspace:developer`, lifetime 600 s. Target: a new service account. The wizard's test times out until the deploy below; that's fine, the resources stay
- [ ] Add the IDs (not secrets) to `infra/deploy.config.json`: `"anthropicFederation": { "ruleId": "fdrl_…", "organizationId": "<uuid>", "serviceAccountId": "svac_…", "workspaceId": "wrkspc_…" }`. Then `cdk diff` (the worker role is replaced by one named `wafgap-worker`, plus `sts:GetWebIdentityToken` limited to that audience) and `cdk deploy`
- [ ] Check: the worker logs `llm auth: workload identity federation` at start-up, the next analysis succeeds, and the Console's Workload identity → authentication history shows the exchange. A failed exchange shows its reason there (`iss` mismatch, wrong role ARN, `jti_reused`)
- [ ] Then remove `LLM_API_KEY` from the secret and delete the old API key in the Claude Console (API keys)

## 8d. Clerk production instance **[M7]**
Users don't move between Clerk instances: switching means everyone signs up again. Delete leftover WAFGap rows of development users first (Supabase SQL editor: `select` then `delete from users where clerk_user_id in (...)`; every table cascades). Deleting users only in the Clerk dashboard leaves their WAFGap data behind.
- [ ] Clerk → **Create production instance** → **Clone development instance**. Domain `app.wafgap.com`, **Primary application** (Clerk's API on `clerk.wafgap.com`, its emails from `@wafgap.com`). Users, SSO credentials, Paths and integrations are not copied
- [ ] **Domains**: add each CNAME Clerk lists (`clerk`, `accounts`, `clkmail`, `clk._domainkey`, `clk2._domainkey`) in Cloudflare as **DNS only (grey cloud)**. A proxied record answers with Cloudflare's IPs and Clerk refuses it; after switching a record back to DNS only, wait for the 5-minute TTL and verify again
- [ ] **SSO connections**: production can't use Clerk's shared OAuth credentials. GitHub: a new **OAuth App** (Settings → Developer settings → OAuth Apps, not the `wafgap` GitHub App) with homepage `https://app.wafgap.com` and callback `https://clerk.wafgap.com/v1/oauth_callback`. Google: Google Cloud → OAuth client of type Web application (JavaScript origin `https://app.wafgap.com`, the same redirect URI; leave "AI-powered agent" unchecked), consent screen with no extra scopes, publishing status **In production**. Paste each client ID and secret into Clerk, or turn the provider off
- [ ] **User & authentication**: turn off **Allow users to delete their accounts** (§3)
- [ ] Paths need nothing: `/sign-in`, `/sign-up` and the sign-out redirect are set in code (`apps/web/lib/auth-paths.ts`, DECISIONS #52)
- [ ] Secrets Manager: set `CLERK_SECRET_KEY` to the production `sk_live_…` (only the worker uses it, for digest addresses)
- [ ] `infra/deploy.config.json` → `clerk`: `jwtKey` = the production PEM public key (API keys → Show JWT public key → PEM, or convert `https://clerk.wafgap.com/.well-known/jwks.json`), `issuer` = `https://clerk.wafgap.com`, `authorizedParties` = `["https://app.wafgap.com"]`. `cdk diff` shows only `CLERK_ISSUER` and `CLERK_JWT_KEY` on the API; then `cdk deploy`
- [ ] Right after, Vercel (Production): `CLERK_SECRET_KEY` = `sk_live_…` (Secret) and `NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY` = `pk_live_…` as **Config**: Vercel refuses a `NEXT_PUBLIC_` variable of type Secret, and a saved Secret can't become Config, so delete and recreate it. Redeploy without the build cache. Sign-in fails between the deploy and the redeploy (web and API trust different instances); keep the gap short. Preview deployments on `*.vercel.app` can't use production keys
- [ ] Check: sign up at `https://app.wafgap.com` (no "Development mode" label; GitHub asks to authorize **WAFGap**), the API logs show 200s, then relink GitHub and recreate projects with new Cloudflare tokens (old ones went with the deleted accounts: delete them in Cloudflare)

## 8e. Billing (Stripe) **[M9]**
**Pro is closed (DECISIONS #67):** `stripePriceId` is left out of `infra/deploy.config.json`. To reopen it, set the price, bring back the paid-plan sections of TERMS.md and PRIVACY.md, and set `maxAnalysesFreePerDay` below `maxAnalysesGlobalPerDay`.

Without these, billing is off: everyone is on Free (1 project) and the Upgrade button is hidden. The API logs `billing off: Stripe not configured`.

Local (sandbox):
- [ ] Use a dedicated Stripe **sandbox** for WAFGap (Dashboard → sandboxes), not another project's account. `stripe login` in it
- [ ] **Managed Payments** (Settings → Managed Payments → enable). Stripe, as Link, is the merchant of record: it calculates, collects, files and remits sales tax/VAT/GST, and handles fraud, disputes and payment support (DECISIONS #59). No tax registrations needed. Review there whether eligible refund requests are auto-approved
- [ ] Product **WAFGap Pro** with tax code `txcd_10103001` (SaaS, business use; must be one labeled "Eligible for Managed Payments") and one recurring **Price**: $19.00 USD monthly (DECISIONS #60), tax behavior **exclusive** (tax added on top). Copy the `price_…` into `.env` as `STRIPE_PRICE_ID`
- [ ] Tax → Settings: a head office address (Stripe needs it on the account)
- [ ] Settings → Business → **support email** (Stripe escalates customer questions there; it may refund if you don't answer within 48 h) and Settings → Checkout: links to `https://app.wafgap.com/terms` and `/privacy`
- [ ] **Customer Portal** (Settings → Billing → Customer portal): allow cancellation **at the end of the billing period**, updating payment methods and viewing invoices; no plan switching. Save it in test mode and again in live mode
- [ ] **Failed payments** (Settings → Billing → Subscriptions and emails): Smart Retries for **at least 7 days** (the grace period), then **cancel the subscription**; turn on Stripe's failed-payment emails to customers
- [ ] A restricted key (Developers → API keys → Create restricted key): **Customers: Write, Checkout Sessions: Write, Customer portal: Write, Subscriptions: Read**, nothing else. `rk_test_…` into `.env` as `STRIPE_SECRET_KEY`
- [ ] `stripe listen --forward-to localhost:4000/stripe/webhook --events checkout.session.completed,customer.subscription.updated,customer.subscription.deleted,invoice.payment_failed`; put the printed `whsec_…` in `.env` as `STRIPE_WEBHOOK_SECRET`, then `pnpm --filter @wafgap/backend dev:api` and the web app
- [ ] Test: Account → Upgrade → (Checkout shows "Sold through Link") card `4242 4242 4242 4242` → back on /account, Pro within seconds. Portal → cancel → still Pro, "ends on …". `stripe trigger invoice.payment_failed` or a test clock with card `4000 0000 0000 0341` for a failed renewal

Production:
- [ ] **Activate the live account** (business details, bank account, identity) and pass the Managed Payments eligibility review
- [ ] Repeat Managed Payments, the product/price, head office, support email, Checkout links, Portal and failed-payment settings in **live mode**
- [ ] Webhook endpoint (Developers → Webhooks → Add endpoint): `https://api.wafgap.com/stripe/webhook`, the four events above only. **Check the list says `customer.subscription.updated`, not `customer.subscription.created`:** the names differ only at the end, and with `created` instead, Checkout still works but portal cancellations never reach WAFGap (the API logs `ignored` for `created`, nothing for the cancellation). Check that Cloudflare's WAF on api.wafgap.com doesn't block Stripe's deliveries (Security → Events); allowlisting [Stripe's webhook IPs](https://docs.stripe.com/ips) in a skip rule is the safest
- [ ] A **live** restricted key with the same four permissions
- [ ] **Deploy first** (the running code rejects unknown keys in the secret), with `"stripePriceId": "price_…"` (live) in `infra/deploy.config.json`. Then add `STRIPE_SECRET_KEY` (`rk_live_…`) and `STRIPE_WEBHOOK_SECRET` (the endpoint's `whsec_…`) to the secret and force a cold start (`cdk deploy` again). The API logs `billing on` with `mode: live`
- [ ] Apply the migration to the cloud database before deploying the code (the human runs it)

## 9. Environment variables
Copy `.env.example` → `.env` (git-ignored) and fill it in as you complete the steps above.
