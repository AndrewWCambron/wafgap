# apps/web

Next.js (App Router) + Clerk + Tailwind, deployed on Vercel (root directory `apps/web`).

Rules:
- **The web app never connects to the database and never holds backend secrets.** All data comes from the backend API, called **only from the Next.js server** through `lib/api.ts` (server components, route handlers, server actions), with the Clerk session token. The browser never calls the API (DECISIONS #36). `API_URL` and `GITHUB_APP_SLUG` are server-only: never `NEXT_PUBLIC_`.
- `lib/api.ts`, `lib/env.ts` and `lib/auth.ts` start with `import "server-only"`. Keep pure logic (error mapping, URL builders, parsing) in files without it, and test those with `node:test` in `test/`.
- Every page, route handler and server action that reads or changes data calls `await requireUser()` (`lib/auth.ts`) first. The API checks the token again on every call. The public `/demo` pages are the exception: they show only the saved data in `lib/demo-findings.json` (written by `gen:demo`, never by hand) and must never call the API.
- Cache Components is on: anything that reads `auth()`, `headers()` or `searchParams` goes inside `<Suspense>`.
- Show API errors with `<ErrorNote>`: it shows only the API's own `{ error: { message } }` text (`lib/api-errors.ts`), never raw upstream bodies.
- CSP: Clerk's strict mode in `proxy.ts` (per-request nonce, `'strict-dynamic'`); static headers in `next.config.ts`. Don't add inline scripts or third-party script hosts without updating both.
- The only server secret allowed here is `CLERK_SECRET_KEY` (used by Clerk's middleware).
- Clerk's sign-in, sign-up and after-sign-out paths live in `lib/auth-paths.ts` (passed to `clerkMiddleware` and `<ClerkProvider>`), not in the Clerk Dashboard (DECISIONS #52).
- Share request/response types with the backend via `@wafgap/shared` zod schemas. Parse API responses with them.
- The Cloudflare API token is entered in one form, sent once to `POST /projects`, and never shown again (display "••••• saved"). Don't keep it in React state longer than the submit.
- Render attack data (paths, queries, user agents) as plain text only. **Never `dangerouslySetInnerHTML`** for anything from events or findings. It's attacker-controlled. ESLint enforces it (`react/no-danger` is an error).
- Show raw event counts next to every verdict (THREAT_MODEL T1).
- Verdict badges: likely_exposed = red, unclear = amber, likely_handled = green, not_applicable = gray. Always add a text label, not just color.
- Keep pages server components by default. Use client components only for interactivity (filters, forms).
- Pagination UI uses the API's opaque `nextCursor`; don't build page numbers.
