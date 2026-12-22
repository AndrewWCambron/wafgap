# services/backend

Runs on **AWS Lambda** (DECISIONS #13). One package, shared code, three kinds of entrypoint:
- `src/api/lambda.ts`: Fastify app wrapped with `@fastify/aws-lambda`, behind an API Gateway HTTP API
- `src/api/local.ts`: the same Fastify app with `app.listen()` for local development (port 4000)
- `src/worker/lambda.ts`: SQS-triggered handler that dispatches jobs: `tick`, `poll_project`, `analyze_finding`, `notify_finding`, `check_dependencies`, `prune`, `digest`, `digest_project`, `digest_email`
- `src/cli/*.ts`: local dev scripts that call the same job functions directly (M1/M2), no SQS needed

The Fastify app is built in `src/api/app.ts` (`buildApp(deps)`) and knows nothing about Lambda. Keep it that way, so moving to a container later is a one-file change.

Suggested layout (create as needed, don't scaffold empty folders):
```
src/
  config.ts           zod-parsed env; throw at init if invalid
  deps.ts             buildApiDeps / buildWorkerDeps: config (+ the JSON secret via aws/secrets.ts withSecrets) → clients, once per Lambda instance (module scope)
  db/                 kysely instance, generated types, repositories (snake ↔ camel mapping here)
  auth/               Clerk JWT verification → { userId }; requireProject()
  crypto/             TokenCipher: KmsTokenCipher (prod), DevTokenCipher (local, refuses NODE_ENV=production); createTokenCipher(config); decryptingTokenSource(db, cipher) and decryptingSlackWebhookSource(cipher) for jobs. Always pass { projectId, purpose } ('waf-credential' or 'slack-webhook')
  github/             createGitHubClient: app JWT, repo-scoped cached installation tokens, getInstallation/getHeadSha/getTree/getFileAtRef (validated inputs, capped responses); webhook signature check. Pass ids, never tokens
  cloudflare/         wires createCloudflareClient (@wafgap/cloudflare: fetch, pagination, retries) with the decrypted token
  billing/            entitlement.ts: pure plan/grace rules from Stripe subscriptions (pro_until); stripe.ts: BillingClient (customers, hosted Checkout/Portal, list subscriptions) and verifyStripeEvent (signature over raw bytes first). DECISIONS #58
  llm/                provider client implementing analyzer's interface; anthropic.ts: keyless auth (STS web identity token → Anthropic federation, DECISIONS #50) or LLM_API_KEY
  jobs/               pollProject.ts, planAnalyses.ts, analyzeFinding.ts, checkDependencies.ts, maintenance.ts (tick, prune), notifyFinding.ts (GitHub Issues, Slack), digest.ts (weekly digest)
  email/              digest.ts: pure weekly email (escaped, one-click headers); token.ts: unsubscribe HMAC; ses.ts: SESv2 sender; clerk.ts: address lookup at send time (never stored or logged)
  notify/             issue.ts: pure issue title/body rendering (untrusted text only in code blocks, THREAT_MODEL T8); slack.ts: escaped message + webhook POST (URL never logged, T7); digest.ts: weekly digest issue + comment
  api/                app.ts, lambda.ts (entry) + lambdaHandler.ts (@fastify/aws-lambda adapter: base64 bodies decoded to bytes, comma query parsing off), local.ts, routes/
  backup/             nightly pg_dump to S3, its own image Lambda (infra/backup): postgres.ts (libpq settings, what is dumped), run.ts (dump → check → upload), lambda.ts (entry). Restore: cli/restore-backup.ts
  worker/             runner.ts (createJobRunner: one job, shared with dev:api), sqs.ts (handleSqsBatch: zod-parse each record, partial batch failures), lambda.ts (entry)
```

Lambda rules:
- **Initialize expensive things at module scope, not inside the handler:** config, secrets, DB pool, SDK clients. Warm invocations reuse them.
- **DB pool: `max: 1` per Lambda instance**, the Supabase **transaction pooler** URL, no prepared statements. Concurrency × 1 = max connections, so reserved concurrency bounds DB load. `createDb` (`src/db/client.ts`) does this. node-postgres only prepares statements for queries with a `name`, and Kysely never names them: **never pass `name` to a raw pg query.** Any database not on this machine is reached only over verified TLS (`src/db/connection.ts`, DECISIONS #62): never open a `pg` connection another way.
- DB rows use the generated snake_case types (`src/db/generated.ts`, no `CamelCasePlugin`: it would also rename keys inside jsonb). Repositories map to camelCase. int8 columns are parsed to `number` (throws above 2^53).
- **Worker returns partial batch failures** (`{ batchItemFailures: [{ itemIdentifier }] }`) so one bad message doesn't retry the whole batch. The SQS event source has `ReportBatchItemFailures` enabled.
- **Every job finishes well inside the function timeout** (worker: 5 min). If a poll might exceed it (a huge backlog), process one time window, save the cursor and enqueue a follow-up `poll_project`. Never loop until done.
- **GitHub webhook HMAC is computed over the raw body bytes.** API Gateway may base64-encode the body (`isBase64Encoded`). Make sure Fastify gets the raw buffer (`addContentTypeParser` with `parseAs: 'buffer'` on the webhook route), then verify before parsing JSON.
- No local filesystem state between invocations. Only `/tmp` is writable, and it isn't shared.

General rules:
- Job functions are idempotent: safe to run twice with the same input (SQS is at-least-once).
- Job functions take dependencies as arguments (`{ db, cf, gh, llm, cipher, now }`) so tests can inject fakes.
- Use `requireProject(db, request.auth.userId, projectId)` (`src/auth/requireProject.ts`) in every project-scoped route. Add a two-user isolation test for every new route.
- Routes require a Clerk session token by default (onRequest hook in `src/api/app.ts`); only routes with `config: { public: true }` skip it. Webhooks that are public must verify their own signature.
- Validate input with `parse(schema, value)` (`src/api/validate.ts`) using schemas from `packages/shared`; throw the typed errors, never `reply.status(...)` by hand. Every error body is `{ error: { code, message } }` (`ApiErrorSchema`).
- API tests mint real RS256 Clerk-style tokens (header `cat: 'cl_B7d4PD111AAA'`, the session-token category `verifyToken` requires) with a throwaway key: see `test/api.test.ts`.
- The logger (pino) has `redact` configured for: `req.headers.authorization`, `*.apiToken`, `*.*.apiToken` (the token arrives as `cloudflare.apiToken`; pino paths take whole keys, no partial-name globs), `*.token`, `*.secret`, `*.privateKey`, `*.cookie`.
- Never put a Cloudflare token or GitHub installation token in a job payload. Payloads carry ids only.
- The daily LLM caps are checked in `analyzeFinding` before calling the LLM. Record token usage on the `scans` row.
- Bundling: CDK's `NodejsFunction` bundles each handler with esbuild. Don't commit `dist/`. Run TS with `tsx` in development.
