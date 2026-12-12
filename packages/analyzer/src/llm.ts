import type { BuiltPrompt } from './prompt.js';

/** Token usage for one analysis, recorded on the `scans` row. */
export interface LlmUsage {
  inputTokens: number;
  outputTokens: number;
  cacheReadInputTokens: number;
  cacheCreationInputTokens: number;
}

interface LlmResultBase {
  /** The model that produced the final answer (differs from the requested one after a refusal fallback). */
  model: string;
  usage: LlmUsage;
}

/**
 * Outcome of one analysis call.
 * - `verdict`: `raw` is untrusted model output; it must go through `validateVerdict` before use.
 * - `refusal`: the model (and any fallback) declined. Record `unclear` with note `refused`.
 * - `incomplete`: the answer was cut off or malformed (e.g. `max_tokens`). Record `unclear`.
 */
export type LlmAnalysis =
  | (LlmResultBase & { kind: 'verdict'; raw: unknown })
  | (LlmResultBase & { kind: 'refusal'; category: string | null })
  | (LlmResultBase & { kind: 'incomplete'; reason: string });

/**
 * The provider interface. It only accepts a `BuiltPrompt` (the output of `buildAnalysisPrompt`),
 * so untrusted text can only reach the model inside the nonce-tagged blocks. Implementations
 * must not give the model any tools. Transport failures (after retries) throw.
 */
export interface LlmClient {
  readonly provider: string;
  analyze(prompt: BuiltPrompt): Promise<LlmAnalysis>;
}
