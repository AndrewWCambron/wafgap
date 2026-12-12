import { z } from 'zod';

/**
 * Backend configuration, parsed from the environment once at startup (module scope in Lambda).
 * Grows as features land (Cloudflare, GitHub, LLM, KMS...). Never put secret values in errors.
 */
const ConfigSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  /**
   * M1–M4: the local database. M5: Supabase transaction pooler URL.
   * Contains the password: it must never appear in logs or errors.
   */
  DATABASE_URL: z
    .string()
    .refine((v) => /^postgres(ql)?:\/\//.test(v), 'must be a postgres:// or postgresql:// URL')
    .refine((v) => URL.canParse(v), 'must be a valid URL'),
  /** THREAT_MODEL T2: findings beyond this per project are stored but marked cap_reached. */
  MAX_FINDINGS_PER_PROJECT: z.coerce.number().int().positive().default(100),
});

export type Config = z.infer<typeof ConfigSchema>;

export class ConfigError extends Error {
  override readonly name = 'ConfigError';
}

/** Throws ConfigError naming the invalid variables and why, never their values. */
export function loadConfig(env: Record<string, string | undefined> = process.env): Config {
  const parsed = ConfigSchema.safeParse(env);
  if (!parsed.success) {
    const problems = parsed.error.issues.map((i) => `${i.path.join('.') || '(root)'}: ${i.message}`);
    throw new ConfigError(`Invalid configuration: ${problems.join('; ')}`);
  }
  return parsed.data;
}
