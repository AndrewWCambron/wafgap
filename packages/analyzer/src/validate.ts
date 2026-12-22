import { LlmVerdictSchema, type CodeRef, type LlmVerdict } from '@wafgap/shared';
import type { LlmAnalysis } from './llm.js';
import type { BuiltPrompt, ProvidedFile } from './prompt.js';

export interface ValidationResult {
  verdict: LlmVerdict;
  /** Set when we overrode the model's verdict, or CODE_TRUNCATED. Stored in findings.analysis_note. */
  note: string | null;
}

/** The verdict stands, but the model didn't see all of the code (MAX_FILE_LINES, MAX_CODE_CHARS). */
export const CODE_TRUNCATED = 'code_truncated';

const FALLBACK: LlmVerdict = {
  verdict: 'unclear',
  confidence: 'low',
  reasoning: 'The automated analysis did not produce a valid result.',
  evidence: [],
  suggestedFix: '',
  injectionSuspected: false,
};

const MAX_REASONING = 1200;

function normalizePath(p: string): string {
  return p.replace(/^(\.\/)+/, '');
}

function downgrade(v: LlmVerdict, prefix: string, keepEvidence: boolean): LlmVerdict {
  return {
    ...v,
    verdict: 'unclear',
    confidence: 'low',
    evidence: keepEvidence ? v.evidence : [],
    reasoning: `[${prefix}] ${v.reasoning}`.slice(0, MAX_REASONING),
  };
}

function evidenceIsValid(e: CodeRef, files: Map<string, ProvidedFile>): boolean {
  const f = files.get(e.file);
  if (!f || e.startLine > e.endLine || e.endLine > f.lineCount) return false;
  const blank = new Set(f.blankLines ?? []);
  for (let line = e.startLine; line <= e.endLine; line++) {
    if (!blank.has(line)) return true;
  }
  return false; // the whole range is blank lines
}

/**
 * Validate the raw output of the LLM. Never throws.
 * - Schema-invalid output → 'unclear' with note 'validation_failed'.
 * - Evidence citing files or lines we didn't send, or only blank lines → 'unclear' with note 'evidence_mismatch'.
 *   Paths are compared after stripping a leading './'; duplicate citations are dropped.
 * - Injection suspected (by the model or the heuristic) and the verdict is 'likely_handled' or
 *   'not_applicable' → 'unclear' with note 'injection_suspected'. An attacker must not be able to buy
 *   a "safe" verdict. 'likely_exposed' is kept (and flagged).
 * - 'likely_handled' or 'likely_exposed' with no evidence → confidence capped at 'low'.
 */
export function validateVerdict(
  raw: unknown,
  providedFiles: ProvidedFile[],
  heuristicInjection: boolean,
): ValidationResult {
  const parsed = LlmVerdictSchema.safeParse(raw);
  if (!parsed.success) {
    return { verdict: { ...FALLBACK, injectionSuspected: heuristicInjection }, note: 'validation_failed' };
  }
  const v: LlmVerdict = { ...parsed.data };
  v.injectionSuspected = v.injectionSuspected || heuristicInjection;

  const seen = new Set<string>();
  v.evidence = v.evidence
    .map((e) => ({ ...e, file: normalizePath(e.file) }))
    .filter((e) => {
      const key = `${e.file}:${e.startLine}:${e.endLine}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });

  const files = new Map(providedFiles.map((f) => [normalizePath(f.path), f]));
  if (v.evidence.some((e) => !evidenceIsValid(e, files))) {
    return {
      verdict: downgrade(v, 'Evidence did not match the provided code; downgraded to unclear.', false),
      note: 'evidence_mismatch',
    };
  }

  if (v.injectionSuspected && (v.verdict === 'likely_handled' || v.verdict === 'not_applicable')) {
    return {
      verdict: downgrade(v, `Possible prompt injection; a "${v.verdict}" verdict is not trusted.`, true),
      note: 'injection_suspected',
    };
  }

  if ((v.verdict === 'likely_exposed' || v.verdict === 'likely_handled') && v.evidence.length === 0) {
    v.confidence = 'low';
  }
  return { verdict: v, note: null };
}

/**
 * The single place an LLM result becomes a stored verdict (CLAUDE.md rule 3).
 * Refusals and incomplete answers become 'unclear'; verdicts go through validateVerdict.
 */
export function acceptAnalysis(
  analysis: LlmAnalysis,
  prompt: Pick<BuiltPrompt, 'providedFiles'>,
  heuristicInjection: boolean,
): ValidationResult {
  switch (analysis.kind) {
    case 'verdict': {
      const result = validateVerdict(analysis.raw, prompt.providedFiles, heuristicInjection);
      const cut = prompt.providedFiles.some((f) => f.truncated);
      return cut && result.note === null ? { ...result, note: CODE_TRUNCATED } : result;
    }
    case 'refusal':
      return {
        verdict: {
          ...FALLBACK,
          reasoning: 'The model declined to analyze this finding.',
          injectionSuspected: heuristicInjection,
        },
        note: `refused:${analysis.category ?? 'unknown'}`,
      };
    case 'incomplete':
      return {
        verdict: {
          ...FALLBACK,
          reasoning: 'The model did not return a complete result.',
          injectionSuspected: heuristicInjection,
        },
        note: `incomplete:${analysis.reason}`,
      };
  }
}
