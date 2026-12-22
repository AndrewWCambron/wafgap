# infra/ (AWS CDK, TypeScript), milestone M5

Target: near-zero idle cost (DECISIONS #13). Everything is serverless and billed per use. Read the cost rules before adding anything.

Resources:
- **No VPC.** Lambdas run outside a VPC, so they reach Supabase, Cloudflare, GitHub and the LLM API directly. No NAT Gateway, no subnets.
- **API Lambda** (`NodejsFunction`, Node.js 22 or newer runtime, **arm64**, 512 MB, 15 s timeout) behind an **API Gateway HTTP API**. Default route throttling: 20 rps burst / 10 rps steady to start. **No CORS**: the browser never calls the API (DECISIONS #36). With a custom domain (`apiDomain`), the execute-api endpoint is disabled so nobody can bypass Cloudflare's WAF.
- **Worker Lambda** (arm64, 1024 MB, 5 min timeout) with an SQS event source: batch size 5, `reportBatchItemFailures: true`. **Event source `maxConcurrency: 5`** (not reserved concurrency: new accounts can have a total limit of 10, and AWS refuses reservations that leave fewer than 100 unreserved; nothing else invokes the worker, so the event source cap is equivalent; DECISIONS #42). This caps parallel jobs, DB connections and LLM spend rate.
- **SQS queue** with visibility timeout **30 min** (AWS recommends at least 6× the worker timeout) + **DLQ** (maxReceiveCount 5) + a CloudWatch alarm on DLQ depth > 0.
- **EventBridge Scheduler:** every 15 minutes → SQS message `{ "type": "tick" }`; daily → `{ "type": "prune" }`; Mondays 14:00 UTC → `{ "type": "digest" }` (M6).
- **SES (M7, when `emailDomain` is set):** a domain identity (Easy DKIM, MAIL FROM `mail.<domain>`) and a configuration set suppressing bounces and complaints. The worker may call `ses:SendEmail` on those two only. DNS records go in Cloudflare by hand (stack outputs). Billed per email, no fixed cost.
- **KMS key** (symmetric, rotation on, retained on delete) for Cloudflare tokens: direct `Encrypt`/`Decrypt`, no envelope encryption (DECISIONS #31). The API may only `kms:Encrypt` and the worker only `kms:Decrypt`, both conditioned on the encryption context `purpose = waf-credential`.
- **Secrets Manager** (one JSON secret, DECISIONS #41): `DATABASE_URL`, `GITHUB_APP_PRIVATE_KEY`, `GITHUB_APP_WEBHOOK_SECRET`, `GITHUB_APP_CLIENT_SECRET`, `GITHUB_STATE_SECRET`, `CLERK_SECRET_KEY` (email digest), `EMAIL_UNSUBSCRIBE_SECRET`, `STRIPE_SECRET_KEY` + `STRIPE_WEBHOOK_SECRET` (M9 billing, API only; the Price id is `stripePriceId` in the deploy config), `LLM_API_KEY` (unused in production since 2026-12-17: the worker is keyless). Values are set by hand, never in CDK code. Lambdas read them once at init and cache them in module scope.
- **Keyless LLM (M7, when `anthropicFederation` is set):** the worker role has the fixed name `wafgap-worker` (Anthropic's federation rule matches its ARN) and may call `sts:GetWebIdentityToken` on `*` only with audience `https://api.anthropic.com` and at most 300 s. That action has no resource type: it is the only allowed `*` resource, and the infra test names it (DECISIONS #50).
- **Nightly backup** (DECISIONS #63): an x86 container-image Lambda (`infra/backup/Dockerfile`, because `pg_dump` isn't in the runtime) on a daily schedule, writing to a private, versioned, retained S3 bucket with about 14 days of history. `cdk deploy` needs Docker for it. Alarms: a failed attempt, and no success for about 30 hours.
- **CloudWatch log groups** with 14-day retention (the default is forever, which slowly costs money).
- **AWS Budgets** alarm at $20/month (email at 80% actual, 100% forecast), for the whole account (a tag filter needs the cost allocation tag activated first).
- **SNS topic** with an email subscription for the DLQ alarm (confirm the email AWS sends).

Region: **us-east-1**, from `region` in the deploy config, never from the AWS profile (DECISIONS #43). The org SCP denies regions other than us-east-1/us-east-2 (us-west-2 is limited). Account Lambda concurrency limit: 1000 since 2026-12-18 (was 10).

Layout: `bin/app.ts` (entry; reads `deploy.config.json`, git-ignored, or `WAFGAP_DEPLOY_CONFIG`), `lib/config.ts` (zod schema for the non-secret deploy settings), `lib/stack.ts`, `test/stack.test.ts` (assertions on the template plus a real esbuild bundle). `esbuild` is a root dev dependency: CDK runs `pnpm exec esbuild` from the repo root. `@aws-sdk/*` is left out of the bundles (the Lambda runtime provides it).
- Synth without real values: `WAFGAP_DEPLOY_CONFIG=deploy.config.example.json pnpm --filter infra exec cdk synth --quiet`. Never name a construct `Default` or `Resource`: CDK drops those ids from logical IDs, so they can collide.

Rules:
- Least-privilege IAM: grant exact actions on exact resources. No `*` actions. No `*` resources except `sts:GetWebIdentityToken` (no resource type; conditioned).
- Tag every resource `project=wafgap`.
- **Never run `cdk deploy` or `cdk destroy`**: the human runs these. You may run `cdk synth` and `cdk diff`.
- Before adding any resource with an hourly or always-on charge (NAT Gateway, ALB, ECS/Fargate, RDS Proxy, provisioned concurrency, interface VPC endpoints), state its approximate monthly cost and ask.
