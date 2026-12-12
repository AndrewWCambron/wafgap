import Anthropic from '@anthropic-ai/sdk';
import { createAnthropicLlm, type AnthropicLlmOptions, type LlmClient } from '@wafgap/analyzer';

export interface AnthropicLlmConfig extends AnthropicLlmOptions {
  /** LLM_API_KEY. When unset, the SDK resolves credentials itself (ANTHROPIC_API_KEY, `ant auth login`). */
  apiKey?: string;
}

/**
 * Build once per Lambda instance (module scope). The SDK retries 429/5xx/connection errors with
 * exponential backoff and honors Retry-After: maxRetries 4 = 5 attempts (CLAUDE.md retry rule).
 */
export function createLlm(cfg: AnthropicLlmConfig = {}): LlmClient {
  const { apiKey, ...opts } = cfg;
  const client = new Anthropic({ ...(apiKey ? { apiKey } : {}), maxRetries: 4, timeout: 120_000 });
  return createAnthropicLlm(client, opts);
}
