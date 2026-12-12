import type { AttackClass } from '@wafgap/shared';

/**
 * Deterministic attack classification. The LLM never decides this.
 * Order matters: the first matching rule wins.
 */
interface Rule {
  cls: AttackClass;
  /** Matched against the Cloudflare rule description (case-insensitive). */
  description?: RegExp;
  /** Matched against the decoded path + query (case-insensitive). */
  request?: RegExp;
}

const RULES: Rule[] = [
  // Scanner probes first: these hit paths that typically don't exist in the target app.
  {
    cls: 'scanner_probe',
    // e.g. the custom rule "Scanner probe - sensitive files" (docs/SETUP.md §5)
    description: /\bscanner\b|sensitive files/i,
    request:
      /(^|\/)(wp-login\.php|wp-admin|xmlrpc\.php|phpmyadmin|\.env(\.|$|\/)|\.git\/|\.aws\/|actuator\/|cgi-bin\/|server-status|\.DS_Store|config\.php)/i,
  },
  { cls: 'sqli', description: /\bsql(i| injection)\b/i, request: /(\bunion\b.+\bselect\b|'\s*or\s+'?\d+'?\s*=\s*'?\d+|\bsleep\s*\(|\bbenchmark\s*\(|;\s*drop\s+table|--\s*$)/i },
  { cls: 'xss', description: /\bxss\b|cross[- ]site scripting/i, request: /(<script|javascript:|onerror\s*=|onload\s*=|<svg[^>]*on\w+=|<img[^>]*on\w+=)/i },
  { cls: 'path_traversal', description: /directory traversal|path traversal/i, request: /(\.\.\/|\.\.\\|%2e%2e%2f|\/etc\/passwd|win\.ini)/i },
  { cls: 'command_injection', description: /command injection|code injection|\brce\b|remote code execution|shellshock|log4(j|shell)/i, request: /(;\s*(cat|ls|id|whoami|wget|curl)\b|\|\s*(cat|id|whoami)\b|`[^`]+`|\$\([^)]+\)|\$\{jndi:)/i },
  { cls: 'ssrf', description: /\bssrf\b|server[- ]side request forgery/i, request: /(169\.254\.169\.254|metadata\.google\.internal|localhost:\d+|127\.0\.0\.1)/i },
  { cls: 'file_inclusion', description: /\b(lfi|rfi)\b|file inclusion/i, request: /(php:\/\/|file:\/\/|data:\/\/|expect:\/\/)/i },
  { cls: 'xxe', description: /\bxxe\b|xml external entit/i, request: /<!ENTITY/i },
  { cls: 'ssti', description: /\bssti\b|template injection/i, request: /(\{\{.*\}\}|\$\{[^}]*\}|<%=)/i },
  { cls: 'deserialization', description: /deserializ/i },
  { cls: 'auth_bypass', description: /auth(entication)? bypass|broken auth|broken access control|privilege escalation/i },
];

function safeDecode(s: string): string {
  try {
    return decodeURIComponent(s.replace(/\+/g, ' '));
  } catch {
    return s;
  }
}

export function classifyAttack(input: {
  ruleDescription?: string | null;
  path: string;
  query?: string | null;
}): AttackClass {
  const desc = input.ruleDescription ?? '';
  const request = safeDecode(`${input.path}${input.query ?? ''}`);

  // Pass 1: rule descriptions are the most reliable signal.
  for (const rule of RULES) {
    if (rule.description && desc && rule.description.test(desc)) return rule.cls;
  }
  // Pass 2: fall back to request content.
  for (const rule of RULES) {
    if (rule.request && rule.request.test(request)) return rule.cls;
  }
  return 'other';
}
