import { LlmVerdictSchema, type LlmVerdict } from '@wafgap/shared';

export interface ValidationResult {
  verdict: LlmVerdict;
  /** Set when we overrode the model's verdict. Stored in findings.analysis_note. */
  note: string | null;
}

const FALLBACK: LlmVerdict = {
  verdict: 'unclear',
  confidence: 'low',
  reasoning: 'The automated analysis did not produce a valid result.',
  evidence: [],
  suggestedFix: '',
  injectionSuspected: false,
};

/**
 * Validate the raw tool-call input from the LLM. Never throws.
 * - Schema-invalid output → 'unclear' with note 'validation_failed'.
 * - Evidence citing files or lines we didn't send → 'unclear' with note 'evidence_mismatch'.
 * - 'likely_handled' or 'likely_exposed' with no evidence → confidence capped at 'low'.
 * - Deterministic injection hits are OR-ed into injectionSuspected.
 */
export function validateVerdict(
  raw: unknown,
  providedFiles: Array<{ path: string; lineCount: number }>,
  heuristicInjection: boolean,
): ValidationResult {
  const parsed = LlmVerdictSchema.safeParse(raw);
  if (!parsed.success) {
    return { verdict: { ...FALLBACK, injectionSuspected: heuristicInjection }, note: 'validation_failed' };
  }
  const v: LlmVerdict = { ...parsed.data };
  v.injectionSuspected = v.injectionSuspected || heuristicInjection;

  const files = new Map(providedFiles.map((f) => [f.path, f.lineCount]));
  const badEvidence = v.evidence.some((e) => {
    const lc = files.get(e.file);
    return lc === undefined || e.startLine > e.endLine || e.endLine > lc;
  });
  if (badEvidence) {
    return {
      verdict: {
        ...v,
        verdict: 'unclear',
        confidence: 'low',
        evidence: [],
        reasoning: `[Evidence did not match the provided code; downgraded to unclear.] ${v.reasoning}`.slice(0, 1200),
      },
      note: 'evidence_mismatch',
    };
  }

  if ((v.verdict === 'likely_exposed' || v.verdict === 'likely_handled') && v.evidence.length === 0) {
    v.confidence = 'low';
  }
  return { verdict: v, note: null };
}
