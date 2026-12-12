/**
 * Deterministic vulnerability-ID extraction from WAF rule descriptions (M2.5, dependency exposure).
 * CVE and GitHub Security Advisory (GHSA) IDs: OSV.dev looks up both.
 * Pure: no I/O. The LLM is never involved.
 */

export interface VulnRef {
  /** Normalized: CVE-2021-44228, GHSA-87fm-7w84-j2px. */
  id: string;
  kind: 'cve' | 'ghsa';
  /** 'explicit': written in the description. 'alias': inferred from a known rule name. */
  via: 'explicit' | 'alias';
}

export const MAX_VULN_IDS_PER_DESCRIPTION = 10;
export const MAX_DESCRIPTION_CHARS = 1000;

/**
 * CVE: `CVE:CVE-2021-44228` (Cloudflare managed rules), `(CVE-2021-44228, ...)`, `cve-…`, `CVE_…`.
 *      Year 1999-2099, sequence 4-7 digits.
 * GHSA: `GHSA-xxxx-xxxx-xxxx` over GitHub's alphabet (23456789cfghjmpqrvwx).
 * Neither may be glued to a preceding letter/digit or followed by more of its own characters.
 */
const VULN_RE =
  /(?<![A-Za-z0-9])(?:CVE[-_](1999|20\d{2})[-_](\d{4,7})(?![0-9])|GHSA-([2-9cfghjmpqrvwx]{4})-([2-9cfghjmpqrvwx]{4})-([2-9cfghjmpqrvwx]{4})(?![A-Za-z0-9]))/gi;

/**
 * Managed rules whose description names no ID. Only add a name seen in real firewall events or in
 * the zone's managed ruleset as listed by the Cloudflare Rulesets API: never guess a rule name.
 * Matched case-insensitively against the whole (trimmed) description.
 */
export const VULN_ALIASES: ReadonlyArray<{ description: string; ids: string[] }> = [
  // Log4Shell and its incomplete-fix follow-up. Both names are in the Cloudflare Managed Free Ruleset.
  { description: 'Log4j Headers', ids: ['CVE-2021-44228', 'CVE-2021-45046'] },
  { description: 'Log4j URI', ids: ['CVE-2021-44228', 'CVE-2021-45046'] },
  // Bash Shellshock and its incomplete-fix follow-up. In the Cloudflare Managed Free Ruleset.
  { description: 'Shellshock', ids: ['CVE-2014-6271', 'CVE-2014-7169'] },
];

function kindOf(id: string): VulnRef['kind'] {
  return id.startsWith('GHSA-') ? 'ghsa' : 'cve';
}

export function extractVulnIds(description: string | null | undefined): VulnRef[] {
  if (!description) return [];
  const text = description.slice(0, MAX_DESCRIPTION_CHARS);
  const out: VulnRef[] = [];
  const seen = new Set<string>();
  const add = (id: string, via: VulnRef['via']) => {
    if (seen.has(id) || out.length >= MAX_VULN_IDS_PER_DESCRIPTION) return;
    seen.add(id);
    out.push({ id, kind: kindOf(id), via });
  };

  for (const m of text.matchAll(VULN_RE)) {
    if (m[1]) add(`CVE-${m[1]}-${m[2]}`, 'explicit');
    else add(`GHSA-${`${m[3]}-${m[4]}-${m[5]}`.toLowerCase()}`, 'explicit');
  }
  if (out.length > 0) return out; // an explicit ID wins over any alias

  const normalized = text.trim().toLowerCase();
  for (const alias of VULN_ALIASES) {
    if (alias.description.toLowerCase() === normalized) alias.ids.forEach((id) => add(id, 'alias'));
  }
  return out;
}
