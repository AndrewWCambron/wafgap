# Decision log

Short records of decisions and why. Add an entry whenever you make a choice someone might later question.

| # | Date | Decision | Why | Alternatives considered |
|---|---|---|---|---|
| 1 | 2026-12-08 | Hosted service, not a GitHub Action | Portfolio value (API, DB, auth, jobs); a dashboard | GitHub Action (simpler, no credential custody) |
| 2 | 2026-12-08 | Static LLM analysis in v1, dynamic replay in v2 | Running arbitrary repos in CI is a project of its own | Docker replay from day one |
| 3 | 2026-12-08 | Findings (route × method × attack class) drive LLM calls | Attackers control event volume → cost exhaustion | Per-event analysis |
| 4 | 2026-12-08 | ~~Next.js on Vercel; API + worker on AWS ECS Fargate~~ **Superseded by #13** | Vercel for the UI; long-running jobs need a worker | All on Vercel; Lambda (connection limits) |
| 5 | 2026-12-08 | Clerk for auth | Fastest Next.js integration; GitHub social login | Supabase Auth, Better Auth, GitHub App user auth |
| 6 | 2026-12-08 | Supabase Postgres (free tier) | $0 to start; RDS ≈ $14/mo + networking | RDS db.t4g.micro |
| 7 | 2026-12-08 | SQL migrations (Supabase CLI) are the schema source of truth; Kysely for queries | Plain SQL is reviewable; generated types | Drizzle, Prisma |
| 8 | 2026-12-08 | Cloudflare tokens encrypted with AWS KMS before storage | DB leak ≠ token leak | Supabase Vault |
| 9 | 2026-12-08 | Supabase Data API disabled + RLS on with no policies | Backend-only access; defense in depth | RLS policies with Clerk JWTs |
| 10 | 2026-12-08 | Free tier paid by us with hard caps; BYO key and Stripe later | Low friction; caps bound cost | BYO key only; paid only |
| 11 | 2026-12-08 | Express is the only supported framework in v1 | Narrow and working beats broad and flaky | Multi-framework from the start |
| 12 | 2026-12-08 | ~~ECS tasks in public subnets, no NAT Gateway~~ **Superseded by #13** (Lambdas run outside a VPC, so no NAT is needed) | A NAT Gateway (~$30+/mo) costs more than everything else | Private subnets + NAT |
| 13 | 2026-12-09 | API and worker on AWS Lambda (API Gateway HTTP API; SQS-triggered worker with reserved concurrency 5); Next.js stays on Vercel | Choosing Supabase's transaction pooler removed the connection-pooling objection to Lambda. ECS + ALB cost ~$40/mo idle vs ~$0 on Lambda's free allowance. Jobs are short (<5 min). Fastify stays framework-agnostic via `@fastify/aws-lambda`, so moving back to containers is cheap | ECS Fargate + ALB (no cold starts, higher idle cost); Lambda Function URL instead of HTTP API (no throttling or custom-domain features) |
