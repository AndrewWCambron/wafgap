import type Anthropic from '@anthropic-ai/sdk';
import { betaZodOutputFormat } from '@anthropic-ai/sdk/helpers/beta/zod';
import { LlmVerdictSchema } from '@wafgap/shared';
import type { LlmAnalysis, LlmClient, LlmUsage } from './llm.js';
import type { BuiltPrompt } from './prompt.js';

type CreateParams = Anthropic.Beta.Messages.MessageCreateParamsNonStreaming;
type BetaMessage = Anthropic.Beta.Messages.BetaMessage;

/**
 * The slice of the SDK client we use. Pass a real `new Anthropic({ maxRetries: 4, timeout })`
 * (the SDK retries 429/5xx with backoff and honors Retry-After) or a fake in tests.
 */
export interface AnthropicMessagesClient {
  beta: { messages: { create(params: CreateParams): PromiseLike<BetaMessage> } };
}

export interface AnthropicLlmOptions {
  model?: string;
  effort?: 'low' | 'medium' | 'high' | 'xhigh' | 'max';
  maxTokens?: number;
  /** Server-side refusal fallback (`fallbacks: "default"`). On by default. */
  refusalFallback?: boolean;
}

export const DEFAULT_ANTHROPIC_MODEL = 'claude-opus-5-5';
export const REFUSAL_FALLBACK_BETA = 'server-side-fallback-2026-07-01';

/** Built once: the verdict schema in the form structured outputs accepts. */
const VERDICT_FORMAT = betaZodOutputFormat(LlmVerdictSchema);

export function buildAnthropicRequest(prompt: BuiltPrompt, opts: AnthropicLlmOptions = {}): CreateParams {
  const fallback = opts.refusalFallback ?? true;
  return {
    model: opts.model ?? DEFAULT_ANTHROPIC_MODEL,
    max_tokens: opts.maxTokens ?? 16_000,
    system: prompt.system,
    messages: [{ role: 'user', content: prompt.user }],
    // Structured outputs instead of a tool call: the model gets no tools at all (THREAT_MODEL T1).
    output_config: { effort: opts.effort ?? 'high', format: { type: 'json_schema', schema: VERDICT_FORMAT.schema } },
    ...(fallback ? { betas: [REFUSAL_FALLBACK_BETA], fallbacks: 'default' as const } : {}),
  };
}

function usageOf(msg: BetaMessage): LlmUsage {
  return {
    inputTokens: msg.usage.input_tokens,
    outputTokens: msg.usage.output_tokens,
    cacheReadInputTokens: msg.usage.cache_read_input_tokens ?? 0,
    cacheCreationInputTokens: msg.usage.cache_creation_input_tokens ?? 0,
  };
}

export function interpretAnthropicResponse(msg: BetaMessage): LlmAnalysis {
  const base = { model: msg.model, usage: usageOf(msg) };
  if (msg.stop_reason === 'refusal') {
    return { ...base, kind: 'refusal', category: msg.stop_details?.category ?? null };
  }
  if (msg.stop_reason !== 'end_turn') {
    return { ...base, kind: 'incomplete', reason: `stop_reason:${msg.stop_reason ?? 'null'}` };
  }
  const text = msg.content
    .filter((b): b is Anthropic.Beta.Messages.BetaTextBlock => b.type === 'text')
    .map((b) => b.text)
    .join('');
  try {
    return { ...base, kind: 'verdict', raw: JSON.parse(text) as unknown };
  } catch {
    return { ...base, kind: 'incomplete', reason: 'invalid_json' };
  }
}

export function createAnthropicLlm(client: AnthropicMessagesClient, opts: AnthropicLlmOptions = {}): LlmClient {
  return {
    provider: 'anthropic',
    async analyze(prompt: BuiltPrompt) {
      const msg = await client.beta.messages.create(buildAnthropicRequest(prompt, opts));
      return interpretAnthropicResponse(msg);
    },
  };
}
