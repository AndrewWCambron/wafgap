/**
 * WAF API credentials (Cloudflare tokens) at rest. CLAUDE.md rule 1, THREAT_MODEL, DECISIONS #31.
 * Every ciphertext is bound to its project (KMS encryption context / AES-GCM additional data),
 * so a ciphertext copied into another project's row does not decrypt.
 */
export interface StoredCredential {
  ciphertext: Buffer;
  /** KMS key ARN, or 'dev:v1' for the local development cipher. */
  keyId: string;
}

export interface CredentialContext {
  projectId: string;
}

export interface TokenCipher {
  encrypt(plaintext: string, ctx: CredentialContext): Promise<StoredCredential>;
  decrypt(stored: StoredCredential, ctx: CredentialContext): Promise<string>;
}

/** Cloudflare tokens are ~40 chars. Anything this long is not a token. */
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
  return { purpose: 'waf-credential', projectId: ctx.projectId.toLowerCase() };
}

export function checkPlaintext(plaintext: string): Buffer {
  if (plaintext.length === 0 || plaintext.length > MAX_CREDENTIAL_CHARS) {
    throw new RangeError(`credential must be 1-${MAX_CREDENTIAL_CHARS} characters`);
  }
  return Buffer.from(plaintext, 'utf8');
}
