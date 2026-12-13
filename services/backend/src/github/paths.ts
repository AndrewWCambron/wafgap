/**
 * Validation for values that end up in GitHub API URLs. Repo paths come from untrusted trees
 * (THREAT_MODEL T6), so every value is checked, then URL-encoded per segment.
 */
export const MAX_REPO_PATH_CHARS = 1024;
const REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const SHA_RE = /^[0-9a-f]{40}$/;
const BRANCH_RE = /^[A-Za-z0-9._\/-]{1,255}$/;
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f\\]/;

/** owner/name, as the projects.github_repo CHECK allows, minus `.` and `..` parts. */
export function isRepoFullName(v: string): boolean {
  return v.length <= 200 && REPO_RE.test(v) && v.split('/').every((p) => p !== '.' && p !== '..');
}

export function isCommitSha(v: string): boolean {
  return SHA_RE.test(v);
}

/** A subset of git's ref-name rules, enough to keep the URL path well-formed. */
export function isBranchName(v: string): boolean {
  return (
    BRANCH_RE.test(v) &&
    !v.startsWith('/') && !v.endsWith('/') && !v.startsWith('-') && !v.includes('//') && !v.includes('..') &&
    !v.endsWith('.lock') && !v.endsWith('.')
  );
}

/** Relative, no `.`/`..` segments, no empty segments, no backslash or control characters. */
export function isSafeRepoPath(v: string): boolean {
  if (v.length === 0 || v.length > MAX_REPO_PATH_CHARS || CONTROL.test(v)) return false;
  return v.split('/').every((s) => s !== '' && s !== '.' && s !== '..');
}

export function encodeSegments(v: string): string {
  return v.split('/').map(encodeURIComponent).join('/');
}
