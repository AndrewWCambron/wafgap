---
name: verify
description: Show that a change actually works, beyond unit tests passing. Use before calling a feature or fix done, and when asked to verify, try out or demo a change.
---

Tests passing isn't the same as the feature working. Exercise the changed behavior the way a user or an attacker would, then show the evidence.

## Setup (works from a fresh clone, test data only)
```bash
pnpm install
pnpm db:start        # local Supabase in Docker; migrations applied. `pnpm db:reset` to start clean
./scripts/check.sh   # lint + typecheck + all tests, ~1 min
```
Never use production keys or the cloud database. Local runs read `.env` themselves; don't open it.

## Exercise the change, by area
- **Backend API routes**: add or extend a test in `services/backend/test/api.test.ts`. It builds the real Fastify app (`buildApp`) against the local DB and mints real Clerk-style tokens. Cover the success path, a second user getting 404 on the first user's project, and invalid input getting 400.
- **Worker jobs**: call the job function directly with fakes injected (`{ db, cf, gh, llm, cipher, now }`), as the existing `test/*.test.ts` do. Run it twice to show it's idempotent.
- **Analyzer** (classification, route discovery, matching, prompts): add fixture cases in `packages/analyzer/test`. For route discovery, add a fixture app that has the new pattern and one that should *not* match.
- **Web app**: `pnpm --filter @wafgap/web typecheck` and `pnpm --filter @wafgap/web build`. Pure logic lives outside `server-only` files and gets a `node:test` in `apps/web/test`. Driving the signed-in UI needs real Clerk dev keys: list what the human should click through instead of claiming it works.
- **Prompt or verdict changes**: ask the human before running `pnpm --filter @wafgap/backend eval:demo -- --repo <path>` (live LLM calls, ~$0.85).
- **Infra**: `pnpm --filter infra exec cdk synth` and check the infra tests. Never deploy.

## Always
1. Try at least one case that **should fail** (bad input, other user's project, oversized payload, attacker-controlled text) and show it's rejected.
2. Report what you ran and paste the relevant output: the test names that cover the change and the check summary line.
3. If something couldn't be verified locally (it needs real Cloudflare, GitHub, Stripe or Clerk), say so plainly and say what the human should check.
