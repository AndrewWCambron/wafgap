---
description: Draft a new database migration following repo conventions
---
Draft a migration for: $ARGUMENTS

1. Read `supabase/CLAUDE.md` and the existing files in `supabase/migrations/`.
2. Show me the SQL first (text + CHECK for enums, RLS enabled with no policies, revokes, `updated_at` trigger, cascade FKs, indexes for the queries that will use it). Explain each index.
3. After I approve: create it with `pnpm db:new <name>`, paste the SQL, run `pnpm db:reset`, regenerate the Kysely types, and run `pnpm typecheck`.
