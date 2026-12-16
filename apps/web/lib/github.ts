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

const REPO = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;

/** owner/name, without "." or ".." segments (the backend's isRepoFullName). */
const isRepo = (repo: string) => repo.length <= 200 && REPO.test(repo) && repo.split("/").every((p) => p !== "." && p !== "..");

/** The issue WAFGap opened for a finding; null when the parts aren't valid. */
export function issueUrl(repo: string, issueNumber: number | null): string | null {
  if (issueNumber === null || !Number.isSafeInteger(issueNumber) || issueNumber <= 0 || !isRepo(repo)) return null;
  return `https://github.com/${repo}/issues/${issueNumber}`;
}
const SHA = /^[0-9a-f]{40}$/;
const UNSAFE = /[\u0000-\u001f\u007f\\]/;

/** Same rules as the backend's isSafeRepoPath: relative, no ./.. or empty segments. */
export function isSafeRepoPath(path: string): boolean {
  if (path.length === 0 || path.length > 1024 || UNSAFE.test(path)) return false;
  return path.split("/").every((s) => s !== "" && s !== "." && s !== "..");
}

/**
 * A link to lines of a file at a commit, or null when any part looks wrong (the file path comes
 * from LLM output, already validated, but it is checked again here before it becomes a URL).
 */
export function blobUrl(repo: string, sha: string | null, file: string, startLine: number, endLine: number): string | null {
  if (!sha || !SHA.test(sha) || !isRepo(repo) || !isSafeRepoPath(file)) return null;
  if (!Number.isInteger(startLine) || !Number.isInteger(endLine) || startLine < 1 || endLine < startLine || endLine > 1_000_000) return null;
  const path = file.split("/").map(encodeURIComponent).join("/");
  return `https://github.com/${repo}/blob/${sha}/${path}#L${startLine}${endLine > startLine ? `-L${endLine}` : ""}`;
}
