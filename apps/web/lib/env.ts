import "server-only";
import { z } from "zod";

/**
 * Server-only settings (DECISIONS #36: the browser never calls the API). Not NEXT_PUBLIC_.
 * Parsed on first use, so a missing value fails the request that needs it, by name.
 */
const EnvSchema = z.object({
  /** http://127.0.0.1:4000 locally; https://api.wafgap.com in production. */
  API_URL: z.url().refine((v) => /^https?:$/.test(new URL(v).protocol), "must be http(s)"),
  /** The GitHub App's slug, for the install link. */
  GITHUB_APP_SLUG: z.string().regex(/^[a-z0-9][a-z0-9-]{0,33}$/, "must be the app slug"),
});

let cached: z.infer<typeof EnvSchema> | null = null;

export function env(): z.infer<typeof EnvSchema> {
  if (cached) return cached;
  const r = EnvSchema.safeParse(process.env);
  if (!r.success) {
    throw new Error(`apps/web configuration: ${r.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; ")}`);
  }
  cached = r.data;
  return cached;
}
