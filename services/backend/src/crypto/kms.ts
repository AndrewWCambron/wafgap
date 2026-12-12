/**
 * Production cipher: AWS KMS Encrypt/Decrypt directly (tokens are far below KMS's 4 KB limit, so
 * no envelope/data key: DECISIONS #31). Decrypt always names our key (KeyId) and passes the
 * project's encryption context. Errors never carry plaintext or upstream text.
 */
import { DecryptCommand, EncryptCommand, type KMSClient } from '@aws-sdk/client-kms';
import { UpstreamError } from '../errors.js';
import {
  checkPlaintext,
  credentialContext,
  CredentialDecryptError,
  type CredentialContext,
  type StoredCredential,
  type TokenCipher,
} from './cipher.js';

/** The two KMS calls we make; tests inject a fake. */
export interface KmsApi {
  encrypt(input: { KeyId: string; Plaintext: Uint8Array; EncryptionContext: Record<string, string> }): Promise<{ CiphertextBlob?: Uint8Array; KeyId?: string }>;
  decrypt(input: { KeyId: string; CiphertextBlob: Uint8Array; EncryptionContext: Record<string, string> }): Promise<{ Plaintext?: Uint8Array; KeyId?: string }>;
}

export function kmsApi(client: KMSClient): KmsApi {
  return {
    encrypt: (input) => client.send(new EncryptCommand(input)),
    decrypt: (input) => client.send(new DecryptCommand(input)),
  };
}

export const KMS_KEY_ARN_RE = /^arn:aws[a-z-]*:kms:[a-z0-9-]+:\d{12}:key\/(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|mrk-[0-9a-f]{32})$/;

/** KMS says the ciphertext/context/key doesn't fit: not an outage, don't retry. */
const NOT_DECRYPTABLE = new Set(['InvalidCiphertextException', 'IncorrectKeyException', 'InvalidKeyUsageException']);

export class KmsTokenCipher implements TokenCipher {
  constructor(
    private readonly kms: KmsApi,
    private readonly keyArn: string,
  ) {
    if (!KMS_KEY_ARN_RE.test(keyArn)) throw new Error('KMS_KEY_ARN must be a KMS key ARN');
  }

  async encrypt(plaintext: string, ctx: CredentialContext): Promise<StoredCredential> {
    const Plaintext = checkPlaintext(plaintext);
    const EncryptionContext = credentialContext(ctx);
    let out: { CiphertextBlob?: Uint8Array; KeyId?: string };
    try {
      out = await this.kms.encrypt({ KeyId: this.keyArn, Plaintext, EncryptionContext });
    } catch (err) {
      throw new UpstreamError(`kms_encrypt_failed:${errorName(err)}`);
    } finally {
      Plaintext.fill(0);
    }
    if (!out.CiphertextBlob || out.KeyId !== this.keyArn) throw new UpstreamError('kms_encrypt_unexpected_response');
    return { ciphertext: Buffer.from(out.CiphertextBlob), keyId: this.keyArn };
  }

  async decrypt(stored: StoredCredential, ctx: CredentialContext): Promise<string> {
    // Never let KMS pick the key from the blob: a dev row or another key's row is refused here.
    if (stored.keyId !== this.keyArn) throw new CredentialDecryptError('foreign key id');
    const EncryptionContext = credentialContext(ctx);
    let out: { Plaintext?: Uint8Array; KeyId?: string };
    try {
      out = await this.kms.decrypt({ KeyId: this.keyArn, CiphertextBlob: stored.ciphertext, EncryptionContext });
    } catch (err) {
      const name = errorName(err);
      if (NOT_DECRYPTABLE.has(name)) throw new CredentialDecryptError(name);
      throw new UpstreamError(`kms_decrypt_failed:${name}`);
    }
    if (!out.Plaintext || out.KeyId !== this.keyArn) throw new UpstreamError('kms_decrypt_unexpected_response');
    return Buffer.from(out.Plaintext).toString('utf8');
  }
}

/** The AWS error class name only (e.g. ThrottlingException), never its message. */
function errorName(err: unknown): string {
  const name = (err as { name?: unknown })?.name;
  return typeof name === 'string' && /^[A-Za-z]{1,64}$/.test(name) ? name : 'Error';
}
