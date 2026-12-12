# supabase/

`migrations/` is the source of truth for the database schema.

Rules:
- **Never edit a migration that may have been applied.** Create a new one: `pnpm db:new <descriptive_name>`.
- Enum-like columns: `text` + `CHECK (... in (...))`, not Postgres enums. To add a value, drop and re-add the constraint in a new migration.
- Every new table: `enable row level security` with **no policies**, plus revoke from `anon`/`authenticated` (copy the pattern at the bottom of the init migration). The backend is the only client.
- Every new table with mutable rows gets `created_at`, `updated_at` and the `set_updated_at` trigger.
- Add indexes for every query the API runs, especially cursor pagination `(project_id, <ts> desc, id desc)`.
- Foreign keys to `projects` use `on delete cascade` so deleting a project deletes its data.
- After a schema change: `pnpm db:reset`, then regenerate the Kysely types with `pnpm --filter @wafgap/backend db:codegen` and commit `services/backend/src/db/generated.ts`. The backend's `pnpm test` fails (`kysely-codegen --verify`) when they're stale. Codegen always reads the local DB (`services/backend/.kysely-codegenrc.json`), never `.env`.
- Test locally with `pnpm db:reset`. **Never run `db push` in any form** (`npx supabase db push --remote`, `pnpm exec supabase db push --remote`): only the human applies migrations to the cloud project, and only from M5. Without `--remote` this CLI version targets the local database. The deny rules in `.claude/settings.json` catch the common forms, not every variant (`npx -y`, `supabase@x.y.z`); the rule above is what counts.

## Skills
Use the supabase-postgres-best-practices skill for query, index and schema design. Ignore any guidance about RLS policies, supabase-js or the Data API: this project uses none of them (Data API is disabled; see DECISIONS #9).
