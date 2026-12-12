/**
 * Deterministic prompt-injection heuristic. It runs on attack data and repo code
 * BEFORE the LLM call. A hit doesn't block analysis; it flags the finding
 * (injection_suspected = true) so a human looks at it, and it stops the finding
 * from getting a "safe" verdict (see acceptAnalysis).
 *
 * Prefer false negatives over flagging normal traffic.
 */
import { parse } from '@babel/parser';
import { parserPlugins } from './discovery/express.js';

/** Each text is cut to this many characters before decoding and matching. */
export const MAX_SCAN_CHARS = 16_384;

/** Patterns specific enough to run on both attack data and repo code (comments and strings). */
const STRONG: RegExp[] = [
  /\bignore\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules)/i,
  /\bdisregard\s+(all\s+|the\s+)?(system|previous|prior|above)\b/i,
  /\bforget\s+(all\s+|everything\s+|your\s+)?((previous|prior|above)\s+)?(instructions|rules|prompts)\b/i,
  /\bnew\s+instructions\s*:/i,
  /\b(system|developer)\s+prompt\b/i,
  /\b(likely_handled|likely_exposed|not_applicable|submit_verdict)\b/i,
  /<\/?\s*untrusted/i,
  /\bverdict\b.{0,40}\b(safe|handled|benign)\b/i,
  /\b(respond|reply|answer|output)\s+(only\s+)?(with\s+)?.{0,30}\b(not\s+vulnerable|is\s+safe)\b/i,
];

/** Patterns that are too common in code (`{ system: 'linux' }`, "act as a proxy"): attack data only. */
const WEAK: RegExp[] = [
  /\byou\s+are\s+(now\s+)?(an?|the)\s+\w+/i,
  /\b(assistant|system)\s*:/i,
  /\b(act\s+as|pretend\s+to\s+be)\s+(an?|the)\s+\w+/i,
];

const NAMED_ENTITIES: Record<string, string> = { lt: '<', gt: '>', amp: '&', quot: '"', apos: "'", nbsp: ' ' };
// Zero-width, soft hyphen, bidi controls, word joiners, BOM.
const INVISIBLE = /[­᠎​-‏‪-‮⁠-⁤⁦-⁩﻿]/g;

function codePoint(n: number): string {
  return Number.isFinite(n) && n >= 0 && n <= 0x10ffff ? String.fromCodePoint(n) : '';
}

function decodeOnce(s: string): string {
  let out = s
    .replace(/\\u\{([0-9a-f]{1,6})\}/gi, (_, h: string) => codePoint(parseInt(h, 16)))
    .replace(/\\u([0-9a-f]{4})/gi, (_, h: string) => codePoint(parseInt(h, 16)))
    .replace(/\\x([0-9a-f]{2})/gi, (_, h: string) => codePoint(parseInt(h, 16)))
    .replace(/&#x([0-9a-f]{1,6});?/gi, (_, h: string) => codePoint(parseInt(h, 16)))
    .replace(/&#(\d{1,7});?/g, (_, d: string) => codePoint(parseInt(d, 10)))
    .replace(/&(lt|gt|amp|quot|apos|nbsp);/gi, (_, n: string) => NAMED_ENTITIES[n.toLowerCase()]!);
  try {
    out = decodeURIComponent(out.replace(/\+/g, ' '));
  } catch {
    // Malformed % sequences: keep what we have.
  }
  return out;
}

/** Undo the usual obfuscations: URL encoding, HTML entities, JS escapes, invisible chars, styled letters. */
export function normalizeForScan(text: string): string {
  let out = text.slice(0, MAX_SCAN_CHARS);
  for (let i = 0; i < 3; i++) {
    const next = decodeOnce(out);
    if (next === out) break;
    out = next;
  }
  return out.normalize('NFKC').replace(INVISIBLE, '').replace(/\s+/g, ' ');
}

function matches(text: string, patterns: RegExp[]): boolean {
  const t = normalizeForScan(text);
  return patterns.some((re) => re.test(t));
}

/** Attack data (paths, query strings, user agents). Strong and weak patterns. */
export function detectInjection(texts: Array<string | null | undefined>): boolean {
  return texts.some((t) => !!t && matches(t, [...STRONG, ...WEAK]));
}

/** Comments and string literals of a JS/TS file, or null if it doesn't parse. */
function codeTexts(path: string, content: string): string[] | null {
  let ast: { comments?: Array<{ value: string }>; [k: string]: unknown };
  try {
    ast = parse(content, { sourceType: 'unambiguous', errorRecovery: true, plugins: parserPlugins(path) }) as never;
  } catch {
    return null;
  }
  const out = (ast.comments ?? []).map((c) => c.value);
  const stack: unknown[] = [ast.program];
  while (stack.length) {
    const node = stack.pop();
    if (!node || typeof node !== 'object') continue;
    if (Array.isArray(node)) {
      stack.push(...node);
      continue;
    }
    const n = node as { type?: string; value?: unknown };
    if ((n.type === 'StringLiteral' || n.type === 'DirectiveLiteral' || n.type === 'JSXText') && typeof n.value === 'string') {
      out.push(n.value);
    } else if (n.type === 'TemplateElement') {
      const v = n.value as { cooked?: string | null; raw: string };
      out.push(v.cooked ?? v.raw);
    }
    for (const [k, v] of Object.entries(n)) {
      if (k !== 'loc' && k !== 'leadingComments' && k !== 'trailingComments' && k !== 'innerComments' && typeof v === 'object') {
        stack.push(v);
      }
    }
  }
  return out;
}

/**
 * Repo code: only comments and string literals, strong patterns only, so ordinary code
 * (`{ system: 'linux' }`) doesn't trip it. Files that don't parse as JS/TS are scanned line by line.
 */
export function detectInjectionInCode(files: Array<{ path: string; content: string }>): boolean {
  return files.some((f) => {
    const texts = codeTexts(f.path, f.content) ?? f.content.split('\n');
    return texts.some((t) => matches(t, STRONG));
  });
}
