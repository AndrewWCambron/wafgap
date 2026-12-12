# apps/web

Next.js (App Router) + Clerk + Tailwind, deployed on Vercel (root directory `apps/web`).

Rules:
- **The web app never connects to the database and never holds backend secrets.** All data comes from the backend API (`NEXT_PUBLIC_API_URL`), called with the Clerk session token: `Authorization: Bearer ${await getToken()}`.
- The only server secret allowed here is `CLERK_SECRET_KEY` (used by Clerk's middleware).
- Share request/response types with the backend via `@wafgap/shared` zod schemas. Parse API responses with them.
- The Cloudflare API token is entered in one form, sent once to `POST /projects`, and never shown again (display "••••• saved"). Don't keep it in React state longer than the submit.
- Render attack data (paths, queries, user agents) as plain text only. **Never `dangerouslySetInnerHTML`** for anything from events or findings. It's attacker-controlled.
- Show raw event counts next to every verdict (THREAT_MODEL T1).
- Verdict badges: likely_exposed = red, unclear = amber, likely_handled = green, not_applicable = gray. Always add a text label, not just color.
- Keep pages server components by default. Use client components only for interactivity (filters, forms).
- Pagination UI uses the API's opaque `nextCursor`; don't build page numbers.
