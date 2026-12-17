import "server-only";
import { auth } from "@clerk/nextjs/server";
import type { z } from "zod";
import { ApiError, toApiError } from "./api-errors";
import { env } from "./env";

/**
 * The only way the web app talks to the API: from the Next.js server, with the Clerk session
 * token. Every response is parsed with its @wafgap/shared schema. No retries: writes must not
 * repeat, and pages can be reloaded.
 */
async function call<T extends z.ZodType>(method: "GET" | "POST" | "PATCH" | "DELETE", path: string, schema: T | null, body?: unknown, opts: { session: boolean } = { session: true }): Promise<z.infer<T>> {
  if (!path.startsWith("/") || path.startsWith("//")) throw new Error("api path must be absolute");
  let token: string | null = null;
  if (opts.session) {
    const { getToken } = await auth();
    token = await getToken();
    if (!token) throw new ApiError(401, "unauthorized", "Not signed in.");
  }

  let res: Response;
  try {
    res = await fetch(new URL(path, env().API_URL), {
      method,
      headers: {
        ...(token ? { authorization: `Bearer ${token}` } : {}),
        accept: "application/json",
        ...(body !== undefined ? { "content-type": "application/json" } : {}),
      },
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.timeout(20_000),
    });
  } catch {
    throw new ApiError(503, "upstream_error", "The WAFGap API is unreachable.");
  }

  if (res.status === 204) return undefined as z.infer<T>;
  const json: unknown = await res.json().catch(() => null);
  if (!res.ok) throw toApiError(res.status, json, res.headers.get("retry-after"));
  if (!schema) return undefined as z.infer<T>;
  const parsed = schema.safeParse(json);
  if (!parsed.success) throw new ApiError(502, "unexpected_response", "The API returned an unexpected response.");
  return parsed.data;
}

export const api = {
  get: <T extends z.ZodType>(path: string, schema: T) => call("GET", path, schema),
  post: <T extends z.ZodType>(path: string, body: unknown, schema: T) => call("POST", path, schema, body),
  patch: <T extends z.ZodType>(path: string, body: unknown, schema: T) => call("PATCH", path, schema, body),
  delete: (path: string) => call("DELETE", path, null),
  /** Without a session: only for public routes authorized by their own token (POST /email/unsubscribe). */
  publicPost: <T extends z.ZodType>(path: string, schema: T) => call("POST", path, schema, undefined, { session: false }),
};
