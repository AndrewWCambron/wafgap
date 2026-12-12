/**
 * Local-development cipher: AES-256-GCM with a key from DEV_TOKEN_KEY. REFUSES to exist when
 * NODE_ENV=production, and the KMS cipher refuses 'dev:' key ids, so a dev-encrypted row can never
 * be read in production. Format: version(1) | iv(12) | tag(16) | ciphertext.
 */
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import {
  checkPlaintext,
  credentialContext,
  CredentialDecryptError,
  type CredentialContext,
  type StoredCredential,
  type TokenCipher,
} from './cipher.js';

export const DEV_KEY_ID = 'dev:v1';
const VERSION = 1;
const IV_BYTES = 12;
const TAG_BYTES = 16;

export class DevTokenCipher implements TokenCipher {
  readonly #key: Buffer;

  constructor(base64Key: string, opts: { nodeEnv?: string } = {}) {
    if (opts.nodeEnv === 'production' || process.env.NODE_ENV === 'production') {
      throw new Error('DevTokenCipher must not be used in production (use KMS)');
    }
    const key = Buffer.from(base64Key, 'base64');
    if (key.length !== 32 || key.toString('base64') !== base64Key.trim()) {
      throw new Error('DEV_TOKEN_KEY must be 32 random bytes, base64 (openssl rand -base64 32)');
    }
    this.#key = key;
  }

  async encrypt(plaintext: string, ctx: CredentialContext): Promise<StoredCredential> {
    const data = checkPlaintext(plaintext);
    const iv = randomBytes(IV_BYTES);
    const cipher = createCipheriv('aes-256-gcm', this.#key, iv);
    cipher.setAAD(aad(ctx));
    const ct = Buffer.concat([cipher.update(data), cipher.final()]);
    return { ciphertext: Buffer.concat([Buffer.from([VERSION]), iv, cipher.getAuthTag(), ct]), keyId: DEV_KEY_ID };
  }

  async decrypt(stored: StoredCredential, ctx: CredentialContext): Promise<string> {
    if (stored.keyId !== DEV_KEY_ID) throw new CredentialDecryptError('not a dev ciphertext');
    const buf = stored.ciphertext;
    if (buf.length < 1 + IV_BYTES + TAG_BYTES + 1 || buf[0] !== VERSION) throw new CredentialDecryptError('unknown format');
    const iv = buf.subarray(1, 1 + IV_BYTES);
    const tag = buf.subarray(1 + IV_BYTES, 1 + IV_BYTES + TAG_BYTES);
    try {
      const decipher = createDecipheriv('aes-256-gcm', this.#key, iv, { authTagLength: TAG_BYTES });
      decipher.setAAD(aad(ctx));
      decipher.setAuthTag(tag);
      return Buffer.concat([decipher.update(buf.subarray(1 + IV_BYTES + TAG_BYTES)), decipher.final()]).toString('utf8');
    } catch {
      throw new CredentialDecryptError('authentication failed');
    }
  }
}

function aad(ctx: CredentialContext): Buffer {
  return Buffer.from(JSON.stringify(credentialContext(ctx)), 'utf8');
}
