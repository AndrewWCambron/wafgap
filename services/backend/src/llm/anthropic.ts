import Anthropic from '@anthropic-ai/sdk';
import { oidcFederationProvider } from '@anthropic-ai/sdk/lib/credentials/oidc-federation';
import type { IdentityTokenProvider } from '@anthropic-ai/sdk/lib/credentials/types';
import { GetWebIdentityTokenCommand, type STSClient } from '@aws-sdk/client-sts';
import { createAnthropicLlm, type AnthropicLlmOptions, type LlmClient } from '@wafgap/analyzer';

/** The audience Anthropic's federation rule matches, and the only one the worker's IAM policy allows. */
export const ANTHROPIC_AUDIENCE = 'https://api.anthropic.com';
/**
 * Lifetime of the AWS-signed JWT. Anthropic mints min(rule lifetime, 2 × the JWT's remaining life),
 * so 300 s still yields the rule's 600 s token. The IAM policy caps it at this value.
 */
export const STS_TOKEN_SECONDS = 300;

/** Workload Identity Federation IDs from the Claude Console (identifiers, not secrets; DECISIONS #50). */
export interface AnthropicFederation {
  ruleId: string;
  organizationId: string;
  serviceAccountId?: string;
  workspaceId?: string;
}

export interface AnthropicLlmConfig extends AnthropicLlmOptions {
  /** LLM_API_KEY. When unset, the SDK resolves credentials itself (ANTHROPIC_API_KEY, `ant auth login`). */
  apiKey?: string;
  /** Keyless: exchange an identity token for a short-lived Anthropic token. Takes precedence over apiKey. */
  federation?: AnthropicFederation & { identityToken: IdentityTokenProvider; /** Tests only. */ fetch?: typeof fetch };
}

/**
 * An AWS-signed OIDC token for the Lambda's own role (STS GetWebIdentityToken; needs outbound web
 * identity federation enabled on the account). Each call asks STS for a new token: Anthropic accepts
 * a token with a `jti` only once, and the SDK calls this again on every refresh.
 */
export function stsIdentityToken(sts: Pick<STSClient, 'send'>): IdentityTokenProvider {
  return async () => {
    const out = await sts.send(new GetWebIdentityTokenCommand({ Audience: [ANTHROPIC_AUDIENCE], SigningAlgorithm: 'RS256', DurationSeconds: STS_TOKEN_SECONDS }));
    if (!out.WebIdentityToken) throw new Error('STS GetWebIdentityToken returned no token');
    return out.WebIdentityToken;
  };
}

/** Client options for the chosen credential. Federation's token is cached and refreshed by the SDK. */
export function anthropicAuth(cfg: Pick<AnthropicLlmConfig, 'apiKey' | 'federation'>): Pick<NonNullable<ConstructorParameters<typeof Anthropic>[0]>, 'apiKey' | 'credentials'> {
  const f = cfg.federation;
  if (f) {
    return {
      credentials: oidcFederationProvider({
        identityTokenProvider: f.identityToken,
        federationRuleId: f.ruleId,
        organizationId: f.organizationId,
        serviceAccountId: f.serviceAccountId,
        workspaceId: f.workspaceId,
        baseURL: 'https://api.anthropic.com',
        fetch: f.fetch ?? fetch,
      }),
    };
  }
  return cfg.apiKey ? { apiKey: cfg.apiKey } : {};
}

/**
 * Build once per Lambda instance (module scope). The SDK retries 429/5xx/connection errors with
 * exponential backoff and honors Retry-After: maxRetries 4 = 5 attempts (CLAUDE.md retry rule).
 */
export function createLlm(cfg: AnthropicLlmConfig = {}): LlmClient {
  const { apiKey, federation, ...opts } = cfg;
  const client = new Anthropic({ ...anthropicAuth({ apiKey, federation }), maxRetries: 4, timeout: 120_000 });
  return createAnthropicLlm(client, opts);
}
