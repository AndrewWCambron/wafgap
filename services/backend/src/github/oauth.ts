/**
 * Linking an installation to a user (DECISIONS #33/#34/#51). GitHub's web sign-in flow with a signed,
 * user-bound `state` and PKCE; the user token proves which installations the GitHub user owns, and
 * for an organization's installation, whether the user is an active admin of that organization.
 * The user token is used for one request and never stored, logged or returned.
 */
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { z } from 'zod';
import { fetchWithRetry, type RetryOptions } from '@wafgap/shared';
import { GITHUB_API, GITHUB_API_VERSION, GitHubApiError } from './client.js';

export const GITHUB_OAUTH = 'https://github.com';
export const STATE_TTL_MS = 10 * 60 * 1000;
const MAX_INSTALLATION_PAGES = 5;
/** Membership checks per link request (one GitHub call each, inside the API's 15 s timeout). */
export const MAX_ORG_CHECKS = 25;
const TIMEOUT_MS = 15_000;

export class InvalidStateError extends Error {
  override readonly name = 'InvalidStateError';
}
/** GitHub refused the code (expired, used, wrong verifier): the user should start again. */
export class OAuthCodeError extends Error {
  override readonly name = 'OAuthCodeError';
}

export interface GitHubOAuthOptions {
  clientId: string;
  clientSecret: string;
  /** Our web app's callback page; must be a Callback URL in the app settings. */
  redirectUrl: string;
  /** HMAC key for state and PKCE verifiers. */
  stateSecret: string;
  fetch?: typeof fetch;
  oauthBase?: string;
  apiBase?: string;
  retry?: RetryOptions;
  now?: () => number;
}

export interface UserInstallation {
  id: number;
  accountId: number;
  accountLogin: string;
  accountType: 'User' | 'Organization';
  suspendedAt: Date | null;
  /**
   * Organizations only: the signed-in GitHub user is an active admin of this organization (checked
   * by numeric org id). Always false for personal accounts, which are matched by account id instead.
   */
  orgAdmin: boolean;
}

const StatePayloadSchema = z.strictObject({
  u: z.uuid(),
  n: z.string().regex(/^[A-Za-z0-9_-]{22}$/),
  e: z.number().int().positive(),
});
const TokenResponseSchema = z.union([
  z.object({ access_token: z.string().min(10).max(1000) }),
  z.object({ error: z.string().max(100) }),
]);
const UserSchema = z.object({ id: z.number().int().positive(), login: z.string().min(1).max(100) });
/** GET /user/memberships/orgs/{org} (needs the app's Members: read organization permission). */
const MembershipSchema = z.object({
  state: z.string().max(20),
  role: z.string().max(40),
  organization: z.object({ id: z.number().int().positive() }),
});
const InstallationsSchema = z.object({
  total_count: z.number().int().nonnegative(),
  installations: z.array(
    z.object({
      id: z.number().int().positive(),
      account: z.object({ id: z.number().int().positive(), login: z.string().min(1).max(100), type: z.enum(['User', 'Organization']) }),
      suspended_at: z.string().nullable().optional(),
    }),
  ),
});

export function createGitHubOAuth(o: GitHubOAuthOptions) {
  const doFetch = o.fetch ?? fetch;
  const now = o.now ?? Date.now;
  const oauthBase = o.oauthBase ?? GITHUB_OAUTH;
  const apiBase = o.apiBase ?? GITHUB_API;
  const mac = (label: string, v: string) => createHmac('sha256', o.stateSecret).update(`${label}.${v}`).digest();
  /** 43 chars of base64url: a valid PKCE verifier, recomputable from the nonce, never stored. */
  const verifierFor = (nonce: string) => mac('pkce', nonce).toString('base64url');

  function issueState(userId: string): { state: string; nonce: string } {
    const nonce = randomBytes(16).toString('base64url');
    const payload = Buffer.from(JSON.stringify({ u: userId, n: nonce, e: now() + STATE_TTL_MS })).toString('base64url');
    return { state: `${payload}.${mac('state', payload).toString('base64url')}`, nonce };
  }

  /** Returns the nonce. Throws InvalidStateError: bad shape, bad signature, expired, other user. */
  function checkState(state: string, userId: string): string {
    const m = /^([A-Za-z0-9_-]{1,400})\.([A-Za-z0-9_-]{43})$/.exec(state);
    if (!m) throw new InvalidStateError('state: malformed');
    const expected = mac('state', m[1]!);
    const given = Buffer.from(m[2]!, 'base64url');
    if (given.length !== expected.length || !timingSafeEqual(given, expected)) throw new InvalidStateError('state: bad signature');
    let p: z.infer<typeof StatePayloadSchema>;
    try {
      p = StatePayloadSchema.parse(JSON.parse(Buffer.from(m[1]!, 'base64url').toString('utf8')));
    } catch {
      throw new InvalidStateError('state: malformed');
    }
    if (p.e < now()) throw new InvalidStateError('state: expired');
    if (p.u !== userId) throw new InvalidStateError('state: other user');
    return p.n;
  }

  async function call(what: string, url: string, init: RequestInit): Promise<unknown> {
    let res: Response;
    try {
      res = await fetchWithRetry(() => doFetch(url, { ...init, redirect: 'error', signal: AbortSignal.timeout(TIMEOUT_MS) }), o.retry);
    } catch {
      throw new GitHubApiError('network', `${what}: network error`);
    }
    if (!res.ok) {
      await res.body?.cancel().catch(() => {});
      throw new GitHubApiError('http', `${what}: HTTP ${res.status}`, res.status);
    }
    try {
      return await res.json();
    } catch {
      throw new GitHubApiError('schema', `${what}: invalid JSON`);
    }
  }

  function parse<T>(what: string, schema: z.ZodType<T>, data: unknown): T {
    const r = schema.safeParse(data);
    if (!r.success) throw new GitHubApiError('schema', `${what}: unexpected response`);
    return r.data;
  }

  const apiHeaders = (token: string) => ({
    accept: 'application/vnd.github+json',
    authorization: `Bearer ${token}`,
    'x-github-api-version': GITHUB_API_VERSION,
    'user-agent': 'wafgap',
  });

  /**
   * Only an active admin of the organization may link its installation: /user/installations also
   * lists org installations that any member can see (DECISIONS #34/#51). The numeric org id must
   * match the installation's account, because logins can be renamed and reused. 404 (not a member)
   * and 403 (e.g. SAML SSO not authorized for this token) mean "not an admin"; other errors throw.
   */
  async function isOrgAdmin(token: string, i: UserInstallation): Promise<boolean> {
    let data: unknown;
    try {
      data = await call('org membership', `${apiBase}/user/memberships/orgs/${encodeURIComponent(i.accountLogin)}`, { headers: apiHeaders(token) });
    } catch (err) {
      if (err instanceof GitHubApiError && (err.status === 404 || err.status === 403)) return false;
      throw err;
    }
    const m = parse('org membership', MembershipSchema, data);
    return m.state === 'active' && m.role === 'admin' && m.organization.id === i.accountId;
  }

  return {
    /** GitHub's sign-in URL for this user, with state + PKCE (S256). */
    authorizeUrl(userId: string): string {
      const { state, nonce } = issueState(userId);
      const challenge = createHash('sha256').update(verifierFor(nonce)).digest('base64url');
      const u = new URL('/login/oauth/authorize', oauthBase);
      u.search = new URLSearchParams({
        client_id: o.clientId,
        redirect_uri: o.redirectUrl,
        state,
        code_challenge: challenge,
        code_challenge_method: 'S256',
      }).toString();
      return u.toString();
    },

    /**
     * Verifies state (before any network call), exchanges the code, and returns the GitHub user
     * and the installations of this app that the user can access. The user token stays here.
     */
    async userInstallations(userId: string, code: string, state: string) {
      const nonce = checkState(state, userId);
      const tokenData = await call('oauth token', `${oauthBase}/login/oauth/access_token`, {
        method: 'POST',
        headers: { accept: 'application/json', 'content-type': 'application/x-www-form-urlencoded', 'user-agent': 'wafgap' },
        body: new URLSearchParams({
          client_id: o.clientId,
          client_secret: o.clientSecret,
          code,
          redirect_uri: o.redirectUrl,
          code_verifier: verifierFor(nonce),
        }).toString(),
      });
      const t = parse('oauth token', TokenResponseSchema, tokenData);
      if ('error' in t) throw new OAuthCodeError('code: invalid or expired');
      const token = t.access_token;

      const user = parse('get user', UserSchema, await call('get user', `${apiBase}/user`, { headers: apiHeaders(token) }));
      const installations: UserInstallation[] = [];
      let truncated = true;
      for (let page = 1; page <= MAX_INSTALLATION_PAGES; page++) {
        const data = parse(
          'user installations',
          InstallationsSchema,
          await call('user installations', `${apiBase}/user/installations?per_page=100&page=${page}`, { headers: apiHeaders(token) }),
        );
        for (const i of data.installations) {
          installations.push({
            id: i.id,
            accountId: i.account.id,
            accountLogin: i.account.login,
            accountType: i.account.type,
            suspendedAt: i.suspended_at ? new Date(i.suspended_at) : null,
            orgAdmin: false,
          });
        }
        if (data.installations.length < 100 || installations.length >= data.total_count) {
          truncated = false;
          break;
        }
      }
      let checks = 0;
      for (const i of installations) {
        if (i.accountType !== 'Organization') continue;
        // Past the cap: not checked, so not linked, and the response says the list was cut short.
        if (checks++ >= MAX_ORG_CHECKS) truncated = true;
        else i.orgAdmin = await isOrgAdmin(token, i);
      }
      return { githubUser: { id: user.id, login: user.login }, installations, truncated };
    },
  };
}

export type GitHubOAuth = ReturnType<typeof createGitHubOAuth>;
