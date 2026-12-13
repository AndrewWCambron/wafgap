/** GitHub URLs we build or follow. Pure: tested in test/github.test.ts. */

const SLUG = /^[a-z0-9][a-z0-9-]{0,33}$/;

export function installUrl(slug: string): string {
  if (!SLUG.test(slug)) throw new Error("invalid GitHub App slug");
  return `https://github.com/apps/${slug}/installations/new`;
}

/** We only ever redirect to GitHub's sign-in page, whatever the API returns. */
export function isGitHubAuthorizeUrl(value: string): boolean {
  if (!URL.canParse(value)) return false;
  const u = new URL(value);
  return u.protocol === "https:" && u.host === "github.com" && u.pathname === "/login/oauth/authorize" && !u.username && !u.password;
}

/** The callback's query parameters, or null if they aren't the shape GitHub sends. */
export function parseCallbackParams(params: Record<string, string | string[] | undefined>): { code: string; state: string } | { error: string } | null {
  const one = (k: string) => (typeof params[k] === "string" ? (params[k] as string) : undefined);
  const error = one("error");
  if (error) return { error: /^[a-z_]{1,64}$/.test(error) ? error : "unknown_error" };
  const code = one("code");
  const state = one("state");
  if (!code || !state || !/^[A-Za-z0-9_-]{1,100}$/.test(code) || state.length > 600) return null;
  return { code, state };
}
