/**
 * Secrets at rest: WAF API credentials (Cloudflare tokens) and Slack webhook URLs. CLAUDE.md
 * rule 1, THREAT_MODEL, DECISIONS #31/#53. Every ciphertext is bound to its purpose and its
 * project (KMS encryption context / AES-GCM additional data), so a ciphertext copied into another
 * project's row, or into the other column, does not decrypt.
 */
export interface StoredCredential {
  ciphertext: Buffer;
  /** KMS key ARN, or 'dev:v1' for the local development cipher. */
  keyId: string;
}

/** What the secret is. Also the KMS encryption context's `purpose`, which IAM conditions name. */
export type CredentialPurpose = 'waf-credential' | 'slack-webhook';
const PURPOSES: readonly CredentialPurpose[] = ['waf-credential', 'slack-webhook'];

export interface CredentialContext {
  projectId: string;
  purpose: CredentialPurpose;
}

export interface TokenCipher {
  encrypt(plaintext: string, ctx: CredentialContext): Promise<StoredCredential>;
  decrypt(stored: StoredCredential, ctx: CredentialContext): Promise<string>;
}

/** Cloudflare tokens are ~40 chars, Slack webhook URLs ~80. Anything this long is neither. */
export const MAX_CREDENTIAL_CHARS = 1000;

/** Decryption failed: wrong project, wrong key, tampered or foreign ciphertext. No details. */
export class CredentialDecryptError extends Error {
  override readonly name = 'CredentialDecryptError';
  constructor(readonly reason: string) {
    super(`credential could not be decrypted (${reason})`);
  }
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The binding both ciphers use. Values are fixed strings plus a validated UUID. */
export function credentialContext(ctx: CredentialContext): Record<string, string> {
  if (!UUID.test(ctx.projectId)) throw new Error('credential context needs a project UUID');
  if (!PURPOSES.includes(ctx.purpose)) throw new Error('credential context needs a known purpose');
  return { purpose: ctx.purpose, projectId: ctx.projectId.toLowerCase() };
}

export function checkPlaintext(plaintext: string): Buffer {
  if (plaintext.length === 0 || plaintext.length > MAX_CREDENTIAL_CHARS) {
    throw new RangeError(`credential must be 1-${MAX_CREDENTIAL_CHARS} characters`);
  }
  return Buffer.from(plaintext, 'utf8');
}
