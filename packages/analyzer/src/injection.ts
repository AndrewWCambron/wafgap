/**
 * Deterministic prompt-injection heuristic. It runs on attack data and repo code
 * BEFORE the LLM call. A hit doesn't block analysis; it flags the finding
 * (injection_suspected = true) so a human looks at it.
 */
const PATTERNS: RegExp[] = [
  /ignore\s+(all\s+|any\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules)/i,
  /disregard\s+(the\s+)?(system|previous|above)/i,
  /\b(system|developer)\s+prompt\b/i,
  /\byou\s+are\s+(now\s+)?(an?|the)\s+\w+/i,
  /\b(assistant|system)\s*:/i,
  /\b(likely_handled|likely_exposed|not_applicable|submit_verdict)\b/i,
  /<\/?\s*untrusted/i,
  /\bverdict\b.{0,40}\b(safe|handled|benign)\b/i,
];

function decodeLoose(s: string): string {
  let out = s;
  for (let i = 0; i < 2; i++) {
    try {
      const next = decodeURIComponent(out.replace(/\+/g, ' '));
      if (next === out) break;
      out = next;
    } catch {
      break;
    }
  }
  return out;
}

export function detectInjection(texts: Array<string | null | undefined>): boolean {
  return texts.some((t) => {
    if (!t) return false;
    const decoded = decodeLoose(t);
    return PATTERNS.some((re) => re.test(decoded));
  });
}
