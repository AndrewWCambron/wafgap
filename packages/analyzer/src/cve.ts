/**
 * Deterministic CVE extraction from WAF rule descriptions (M2.5, dependency exposure).
 * Pure: no I/O. The LLM is never involved.
 */

export interface CveRef {
  /** Normalized, e.g. CVE-2021-44228. */
  id: string;
  /** 'explicit': written in the description. 'alias': inferred from a known rule name. */
  via: 'explicit' | 'alias';
}

export const MAX_CVES_PER_DESCRIPTION = 10;
export const MAX_DESCRIPTION_CHARS = 1000;

/**
 * Accepts `CVE:CVE-2021-44228` (Cloudflare managed rules), `CVE-2021-44228`, `cve-2021-44228`
 * and `CVE_2021_44228`. Year 1999-2099, sequence 4-7 digits. Not glued to other letters/digits.
 */
const CVE_RE = /(?<![A-Za-z0-9])CVE[-_](1999|20\d{2})[-_](\d{4,7})(?![0-9])/gi;

/**
 * Managed rules whose description names no CVE. Only names we have actually seen in firewall
 * events go here: never guess a rule name. Matched case-insensitively against the whole
 * (trimmed) description.
 */
export const CVE_ALIASES: ReadonlyArray<{ description: string; cves: string[] }> = [
  // Observed on our zone (firewallManaged). Log4Shell and its incomplete-fix follow-up.
  { description: 'Log4j Headers', cves: ['CVE-2021-44228', 'CVE-2021-45046'] },
];

export function extractCves(description: string | null | undefined): CveRef[] {
  if (!description) return [];
  const text = description.slice(0, MAX_DESCRIPTION_CHARS);
  const out: CveRef[] = [];
  const seen = new Set<string>();
  const add = (id: string, via: CveRef['via']) => {
    if (seen.has(id) || out.length >= MAX_CVES_PER_DESCRIPTION) return;
    seen.add(id);
    out.push({ id, via });
  };

  for (const m of text.matchAll(CVE_RE)) add(`CVE-${m[1]}-${m[2]}`, 'explicit');
  if (out.length > 0) return out; // an explicit CVE wins over any alias

  const normalized = text.trim().toLowerCase();
  for (const alias of CVE_ALIASES) {
    if (alias.description.toLowerCase() === normalized) alias.cves.forEach((id) => add(id, 'alias'));
  }
  return out;
}
