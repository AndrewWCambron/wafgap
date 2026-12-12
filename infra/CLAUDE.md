# infra/ (AWS CDK, TypeScript), milestone M5

Target: near-zero idle cost (DECISIONS #13). Everything is serverless and billed per use. Read the cost rules before adding anything.

Resources:
- **No VPC.** Lambdas run outside a VPC, so they reach Supabase, Cloudflare, GitHub and the LLM API directly. No NAT Gateway, no subnets.
- **API Lambda** (`NodejsFunction`, Node.js 22 or newer runtime, **arm64**, 512 MB, 15 s timeout) behind an **API Gateway HTTP API**. Default route throttling: 20 rps burst / 10 rps steady to start. CORS: only the Vercel domain and localhost.
- **Worker Lambda** (arm64, 1024 MB, 5 min timeout) with an SQS event source: batch size 5, `reportBatchItemFailures: true`. **Reserved concurrency: 5.** This caps parallel jobs, DB connections and LLM spend rate.
- **SQS queue** with visibility timeout **30 min** (AWS recommends at least 6× the worker timeout) + **DLQ** (maxReceiveCount 5) + a CloudWatch alarm on DLQ depth > 0.
- **EventBridge Scheduler:** every 15 minutes → SQS message `{ "type": "tick" }`; daily → `{ "type": "prune" }`.
- **KMS key** (symmetric) for Cloudflare token envelope encryption. Only the two Lambda roles may use it.
- **Secrets Manager:** `DATABASE_URL`, `GITHUB_APP_PRIVATE_KEY`, `GITHUB_APP_WEBHOOK_SECRET`, `CLERK_SECRET_KEY`, `LLM_API_KEY`. Values are set by hand, never in CDK code. Lambdas read them once at init and cache them in module scope.
- **CloudWatch log groups** with 14-day retention (the default is forever, which slowly costs money).
- **AWS Budgets** alarm at $20/month (email).

Rules:
- Least-privilege IAM: grant exact actions on exact resources. No `*` actions.
- Tag every resource `project=wafgap`.
- **Never run `cdk deploy` or `cdk destroy`**: the human runs these. You may run `cdk synth` and `cdk diff`.
- Before adding any resource with an hourly or always-on charge (NAT Gateway, ALB, ECS/Fargate, RDS Proxy, provisioned concurrency, interface VPC endpoints), state its approximate monthly cost and ask.
