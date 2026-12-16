/**
 * GitHub App client: app JWT → scoped installation tokens → repo reads and (M6) WAFGap's own issues.
 * No SDK: node:crypto + fetch (DECISIONS #33). Every response is size-capped and zod-validated;
 * retries follow the shared policy. Installation tokens live only in this module's memory:
 * never logged, never in errors, never in job payloads.
 */
import { createPrivateKey, sign, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import { MAX_DISCOVERY_FILE_BYTES } from '@wafgap/analyzer';
import { fetchWithRetry, type RetryOptions } from '@wafgap/shared';
import { encodeSegments, isBranchName, isCommitSha, isRepoFullName, isSafeRepoPath } from './paths.js';

export const GITHUB_API = 'https://api.github.com';
/** Checked against GET /versions on 2026-12-13. */
export const GITHUB_API_VERSION = '2026-03-10';
const TIMEOUT_MS = 15_000;
const MAX_JSON_BYTES = 1024 * 1024;
/** GitHub itself truncates recursive trees at 100 000 entries / 7 MB. */
export const MAX_TREE_BYTES = 12 * 1024 * 1024;
export const MAX_TREE_FILES = 20_000;
/** Reuse a token until this long before it expires (they last 1 h). */
const TOKEN_REFRESH_MARGIN_MS = 5 * 60 * 1000;
const MAX_CACHED_TOKENS = 200;

export type GitHubErrorKind = 'http' | 'network' | 'schema' | 'too_large' | 'binary' | 'invalid_input';

/** Safe to log: a fixed operation name and the status. Never upstream text, URLs or tokens. */
export class GitHubApiError extends Error {
  override readonly name = 'GitHubApiError';
  constructor(
    readonly kind: GitHubErrorKind,
    message: string,
    readonly status?: number,
  ) {
    super(message);
  }
}

export type Permission = 'read' | 'write';
export type TokenPermissions = Partial<Record<'contents' | 'issues' | 'metadata', Permission>>;

export interface GitHubClientOptions {
  /** Client ID (recommended by GitHub) or numeric App ID: the JWT's `iss`. */
  appId: string;
  /** PEM (PKCS#1 as downloaded, or PKCS#8). */
  privateKey: string | KeyObject;
  fetch?: typeof fetch;
  apiBase?: string;
  retry?: RetryOptions;
  /** Epoch ms. */
  now?: () => number;
}

export interface Installation {
  id: number;
  accountLogin: string;
  accountType: 'User' | 'Organization';
  suspendedAt: Date | null;
}

export interface RepoTree {
  /** Blob paths that passed isSafeRepoPath, with sizes. */
  files: Array<{ path: string; size: number }>;
  /** GitHub truncated the tree, or we stopped at MAX_TREE_FILES. */
  truncated: boolean;
  /** Entries dropped for unsafe paths. */
  skipped: number;
}

export const MAX_LISTED_REPOS = 500;
/** notify's token: issues only, for one repo. */
const ISSUES_WRITE: TokenPermissions = { issues: 'write', metadata: 'read' };

export interface InstallationRepo {
  fullName: string;
  defaultBranch: string;
  private: boolean;
}

const RepoSchema = z.object({ full_name: z.string().max(200), default_branch: z.string().min(1).max(255), private: z.boolean() });
const RepoListSchema = z.object({
  total_count: z.number().int().nonnegative(),
  repositories: z.array(z.object({ full_name: z.string().max(200), default_branch: z.string().max(255), private: z.boolean() })),
});

/** An issue as notify sees it. `body` is untrusted text (anyone with access can edit it). */
export interface GitHubIssue {
  number: number;
  state: 'open' | 'closed';
  title: string;
  body: string;
  authorLogin: string;
  authorIsBot: boolean;
}
export const MAX_ISSUE_PAGES = 5;
const IssueSchema = z.object({
  number: z.number().int().positive(),
  state: z.enum(['open', 'closed']),
  title: z.string().max(1024),
  body: z.string().max(262_144).nullable().optional(),
  user: z.object({ login: z.string().max(100), type: z.string().max(50) }).nullable(),
  pull_request: z.unknown().optional(),
});
const toIssue = (i: z.infer<typeof IssueSchema>): GitHubIssue => ({
  number: i.number,
  state: i.state,
  title: i.title,
  body: i.body ?? '',
  authorLogin: i.user?.login ?? '',
  authorIsBot: i.user?.type === 'Bot',
});
const AppSchema = z.object({ slug: z.string().regex(/^[a-z0-9][a-z0-9-]{0,33}$/) });

const b64url = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url');

/** RS256 app JWT: iat 60 s in the past (clock drift), exp 9 min ahead (GitHub's max is 10). */
export function createAppJwt(appId: string, key: KeyObject, nowMs: number): string {
  const now = Math.floor(nowMs / 1000);
  const data = `${b64url({ alg: 'RS256', typ: 'JWT' })}.${b64url({ iat: now - 60, exp: now + 9 * 60, iss: appId })}`;
  return `${data}.${sign('sha256', Buffer.from(data), key).toString('base64url')}`;
}

const InstallationSchema = z.object({
  id: z.number().int().positive(),
  account: z.object({ login: z.string().min(1).max(100), type: z.enum(['User', 'Organization']) }),
  suspended_at: z.string().nullable().optional(),
});
const TokenSchema = z.object({ token: z.string().min(20).max(500), expires_at: z.iso.datetime({ offset: true }) });
const RefSchema = z.object({ object: z.object({ sha: z.string().regex(/^[0-9a-f]{40}$/), type: z.literal('commit') }) });
const TreeSchema = z.object({
  truncated: z.boolean(),
  tree: z.array(z.object({ path: z.string(), type: z.string(), size: z.number().int().nonnegative().optional() })),
});

/** Reads at most `max` bytes; refuses early on Content-Length. */
async function readCapped(res: Response, max: number, what: string): Promise<Uint8Array> {
  const declared = Number(res.headers.get('content-length') ?? NaN);
  if (Number.isFinite(declared) && declared > max) {
    await res.body?.cancel().catch(() => {});
    throw new GitHubApiError('too_large', `${what}: response too large`);
  }
  if (!res.body) return new Uint8Array();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for await (const chunk of res.body) {
    total += chunk.byteLength;
    if (total > max) {
      await res.body.cancel().catch(() => {});
      throw new GitHubApiError('too_large', `${what}: response too large`);
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

export function createGitHubClient(options: GitHubClientOptions) {
  const key = typeof options.privateKey === 'string' ? createPrivateKey(options.privateKey) : options.privateKey;
  if (key.asymmetricKeyType !== 'rsa') throw new Error('GitHub App private key must be an RSA key');
  const doFetch = options.fetch ?? fetch;
  const base = options.apiBase ?? GITHUB_API;
  const now = options.now ?? Date.now;
  const tokens = new Map<string, { token: string; expiresAt: number }>();
  let botLogin: string | null = null;

  async function request(
    what: string,
    path: string,
    auth: string,
    init: { method?: string; body?: unknown; accept?: string } = {},
  ): Promise<Response> {
    let res: Response;
    try {
      res = await fetchWithRetry(
        () =>
          doFetch(`${base}${path}`, {
            method: init.method ?? 'GET',
            headers: {
              accept: init.accept ?? 'application/vnd.github+json',
              authorization: `Bearer ${auth}`,
              'x-github-api-version': GITHUB_API_VERSION,
              'user-agent': 'wafgap',
              ...(init.body !== undefined ? { 'content-type': 'application/json' } : {}),
            },
            ...(init.body !== undefined ? { body: JSON.stringify(init.body) } : {}),
            redirect: 'error',
            signal: AbortSignal.timeout(TIMEOUT_MS),
          }),
        options.retry,
      );
    } catch {
      throw new GitHubApiError('network', `${what}: network error`);
    }
    return res;
  }

  async function json<T>(what: string, res: Response, schema: z.ZodType<T>, max = MAX_JSON_BYTES): Promise<T> {
    if (!res.ok) {
      await res.body?.cancel().catch(() => {});
      throw new GitHubApiError('http', `${what}: HTTP ${res.status}`, res.status);
    }
    const bytes = await readCapped(res, max, what);
    let data: unknown;
    try {
      data = JSON.parse(Buffer.from(bytes).toString('utf8'));
    } catch {
      throw new GitHubApiError('schema', `${what}: invalid JSON`);
    }
    const parsed = schema.safeParse(data);
    if (!parsed.success) throw new GitHubApiError('schema', `${what}: unexpected response`);
    return parsed.data;
  }

  function checkRepo(repo: string) {
    if (!isRepoFullName(repo)) throw new GitHubApiError('invalid_input', 'invalid repository name');
  }
  function checkSha(sha: string) {
    if (!isCommitSha(sha)) throw new GitHubApiError('invalid_input', 'invalid commit sha');
  }
  function checkIssue(n: number) {
    if (!Number.isSafeInteger(n) || n <= 0) throw new GitHubApiError('invalid_input', 'invalid issue number');
  }
  function checkInstallation(id: number) {
    if (!Number.isSafeInteger(id) || id <= 0) throw new GitHubApiError('invalid_input', 'invalid installation id');
  }

  /**
   * A token for ONE repo with only the given permissions; cached until near expiry.
   * `repo: null` (all of the installation's repos) is only for listing them, with metadata: read.
   */
  async function installationToken(installationId: number, repo: string | null, permissions: TokenPermissions): Promise<string> {
    checkInstallation(installationId);
    if (repo === null) {
      if (Object.entries(permissions).some(([k, v]) => k !== 'metadata' || v !== 'read')) {
        throw new GitHubApiError('invalid_input', 'an unscoped token may only read metadata');
      }
    } else checkRepo(repo);
    const perms = Object.fromEntries(Object.entries(permissions).sort(([a], [b]) => a.localeCompare(b)));
    const cacheKey = `${installationId}|${repo?.toLowerCase() ?? '*'}|${JSON.stringify(perms)}`;
    const cached = tokens.get(cacheKey);
    if (cached && cached.expiresAt - TOKEN_REFRESH_MARGIN_MS > now()) return cached.token;

    const res = await request('installation token', `/app/installations/${installationId}/access_tokens`, createAppJwt(options.appId, key, now()), {
      method: 'POST',
      body: repo === null ? { permissions: perms } : { repositories: [repo.split('/')[1]], permissions: perms },
    });
    const t = await json('installation token', res, TokenSchema);
    if (tokens.size >= MAX_CACHED_TOKENS) tokens.delete(tokens.keys().next().value!);
    tokens.set(cacheKey, { token: t.token, expiresAt: Date.parse(t.expires_at) });
    return t.token;
  }

  return {
    installationToken,

    /**
     * The repo through this installation (token limited to it, metadata: read). null when the
     * installation can't access it (GitHub refuses the scoped token with 422, or 404).
     */
    async getRepository(installationId: number, repo: string): Promise<InstallationRepo | null> {
      let token: string;
      try {
        token = await installationToken(installationId, repo, { metadata: 'read' });
      } catch (err) {
        if (err instanceof GitHubApiError && (err.status === 422 || err.status === 404)) return null;
        throw err;
      }
      const res = await request('get repository', `/repos/${encodeSegments(repo)}`, token);
      if (res.status === 404) {
        await res.body?.cancel().catch(() => {});
        return null;
      }
      const r = await json('get repository', res, RepoSchema);
      if (r.full_name.toLowerCase() !== repo.toLowerCase()) return null;
      return { fullName: r.full_name, defaultBranch: r.default_branch, private: r.private };
    },

    /** The repos the installation can see (onboarding picker), up to MAX_LISTED_REPOS. */
    async listRepositories(installationId: number): Promise<{ repos: InstallationRepo[]; truncated: boolean }> {
      const token = await installationToken(installationId, null, { metadata: 'read' });
      const repos: InstallationRepo[] = [];
      for (let page = 1; page <= MAX_LISTED_REPOS / 100; page++) {
        const res = await request('list repositories', `/installation/repositories?per_page=100&page=${page}`, token);
        const r = await json('list repositories', res, RepoListSchema, 4 * MAX_JSON_BYTES);
        for (const x of r.repositories) {
          if (isRepoFullName(x.full_name)) repos.push({ fullName: x.full_name, defaultBranch: x.default_branch, private: x.private });
        }
        if (r.repositories.length < 100 || repos.length >= r.total_count) return { repos, truncated: false };
      }
      return { repos, truncated: true };
    },

    /** App-level call (JWT). 404 → null: unknown or uninstalled. */
    async getInstallation(installationId: number): Promise<Installation | null> {
      checkInstallation(installationId);
      const res = await request('get installation', `/app/installations/${installationId}`, createAppJwt(options.appId, key, now()));
      if (res.status === 404) {
        await res.body?.cancel().catch(() => {});
        return null;
      }
      const i = await json('get installation', res, InstallationSchema);
      return {
        id: i.id,
        accountLogin: i.account.login,
        accountType: i.account.type,
        suspendedAt: i.suspended_at ? new Date(i.suspended_at) : null,
      };
    },

    /** This app's bot login (`<slug>[bot]`): only issues it opened are WAFGap's. Cached. */
    async appBotLogin(): Promise<string> {
      if (!botLogin) {
        const res = await request('get app', '/app', createAppJwt(options.appId, key, now()));
        botLogin = `${(await json('get app', res, AppSchema)).slug}[bot]`;
      }
      return botLogin;
    },

    /** Creates the label; one that already exists (422) is fine. */
    async ensureLabel(installationId: number, repo: string, label: { name: string; color: string; description: string }): Promise<void> {
      checkRepo(repo);
      const token = await installationToken(installationId, repo, ISSUES_WRITE);
      const res = await request('create label', `/repos/${encodeSegments(repo)}/labels`, token, { method: 'POST', body: label });
      await res.body?.cancel().catch(() => {});
      if (!res.ok && res.status !== 422) throw new GitHubApiError('http', `create label: HTTP ${res.status}`, res.status);
    },

    /** Issues (not pull requests) with this label, any state, newest first, up to MAX_ISSUE_PAGES pages. */
    async listIssuesWithLabel(installationId: number, repo: string, label: string): Promise<GitHubIssue[]> {
      checkRepo(repo);
      const token = await installationToken(installationId, repo, ISSUES_WRITE);
      const out: GitHubIssue[] = [];
      for (let page = 1; page <= MAX_ISSUE_PAGES; page++) {
        const res = await request(
          'list issues',
          `/repos/${encodeSegments(repo)}/issues?labels=${encodeURIComponent(label)}&state=all&per_page=100&page=${page}`,
          token,
        );
        const items = await json('list issues', res, z.array(IssueSchema).max(100), 8 * MAX_JSON_BYTES);
        for (const i of items) if (i.pull_request === undefined) out.push(toIssue(i));
        if (items.length < 100) break;
      }
      return out;
    },

    /** null: gone (404, or 410 when deleted or transferred). */
    async getIssue(installationId: number, repo: string, issueNumber: number): Promise<GitHubIssue | null> {
      checkRepo(repo);
      checkIssue(issueNumber);
      const token = await installationToken(installationId, repo, ISSUES_WRITE);
      const res = await request('get issue', `/repos/${encodeSegments(repo)}/issues/${issueNumber}`, token);
      if (res.status === 404 || res.status === 410) {
        await res.body?.cancel().catch(() => {});
        return null;
      }
      const i = await json('get issue', res, IssueSchema);
      return i.pull_request === undefined ? toIssue(i) : null;
    },

    async createIssue(installationId: number, repo: string, issue: { title: string; body: string; labels: string[] }): Promise<GitHubIssue> {
      checkRepo(repo);
      const token = await installationToken(installationId, repo, ISSUES_WRITE);
      const res = await request('create issue', `/repos/${encodeSegments(repo)}/issues`, token, { method: 'POST', body: issue });
      return toIssue(await json('create issue', res, IssueSchema));
    },

    async updateIssue(
      installationId: number,
      repo: string,
      issueNumber: number,
      patch: { title?: string; body?: string; state?: 'open' | 'closed'; state_reason?: 'completed' | 'not_planned' | 'reopened' },
    ): Promise<void> {
      checkRepo(repo);
      checkIssue(issueNumber);
      const token = await installationToken(installationId, repo, ISSUES_WRITE);
      const res = await request('update issue', `/repos/${encodeSegments(repo)}/issues/${issueNumber}`, token, { method: 'PATCH', body: patch });
      await json('update issue', res, IssueSchema);
    },

    async commentOnIssue(installationId: number, repo: string, issueNumber: number, body: string): Promise<void> {
      checkRepo(repo);
      checkIssue(issueNumber);
      const token = await installationToken(installationId, repo, ISSUES_WRITE);
      const res = await request('comment on issue', `/repos/${encodeSegments(repo)}/issues/${issueNumber}/comments`, token, { method: 'POST', body: { body } });
      await res.body?.cancel().catch(() => {});
      if (!res.ok) throw new GitHubApiError('http', `comment on issue: HTTP ${res.status}`, res.status);
    },

    /** The commit SHA at the tip of `branch`. 404 → null. */
    async getHeadSha(installationId: number, repo: string, branch: string): Promise<string | null> {
      checkRepo(repo);
      if (!isBranchName(branch)) throw new GitHubApiError('invalid_input', 'invalid branch name');
      const token = await installationToken(installationId, repo, { contents: 'read' });
      const res = await request('get branch', `/repos/${encodeSegments(repo)}/git/ref/heads/${encodeSegments(branch)}`, token);
      if (res.status === 404) {
        await res.body?.cancel().catch(() => {});
        return null;
      }
      return (await json('get branch', res, RefSchema)).object.sha;
    },

    /** Every blob in the tree at `sha` (recursive). Unsafe paths are dropped and counted. */
    async getTree(installationId: number, repo: string, sha: string): Promise<RepoTree> {
      checkRepo(repo);
      checkSha(sha);
      const token = await installationToken(installationId, repo, { contents: 'read' });
      const res = await request('get tree', `/repos/${encodeSegments(repo)}/git/trees/${sha}?recursive=1`, token);
      const t = await json('get tree', res, TreeSchema, MAX_TREE_BYTES);
      const files: RepoTree['files'] = [];
      let skipped = 0;
      let truncated = t.truncated;
      for (const e of t.tree) {
        if (e.type !== 'blob') continue;
        if (!isSafeRepoPath(e.path)) {
          skipped++;
          continue;
        }
        if (files.length >= MAX_TREE_FILES) {
          truncated = true;
          break;
        }
        files.push({ path: e.path, size: e.size ?? 0 });
      }
      return { files, truncated, skipped };
    },

    /**
     * One file's UTF-8 text at a commit. null when it doesn't exist there. Throws 'too_large'
     * above `maxBytes` (default: the discovery cap) and 'binary' for non-UTF-8 content.
     */
    async getFileAtRef(
      installationId: number,
      repo: string,
      path: string,
      sha: string,
      maxBytes: number = MAX_DISCOVERY_FILE_BYTES,
    ): Promise<string | null> {
      checkRepo(repo);
      checkSha(sha);
      if (!isSafeRepoPath(path)) throw new GitHubApiError('invalid_input', 'invalid file path');
      const token = await installationToken(installationId, repo, { contents: 'read' });
      const res = await request('get file', `/repos/${encodeSegments(repo)}/contents/${encodeSegments(path)}?ref=${sha}`, token, {
        accept: 'application/vnd.github.raw+json',
      });
      if (res.status === 404) {
        await res.body?.cancel().catch(() => {});
        return null;
      }
      if (!res.ok) {
        await res.body?.cancel().catch(() => {});
        throw new GitHubApiError('http', `get file: HTTP ${res.status}`, res.status);
      }
      const bytes = await readCapped(res, maxBytes, 'get file');
      try {
        return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
      } catch {
        throw new GitHubApiError('binary', 'get file: not UTF-8 text');
      }
    },
  };
}

export type GitHubClient = ReturnType<typeof createGitHubClient>;
