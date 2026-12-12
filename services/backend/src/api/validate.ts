import type { z } from 'zod';
import { ValidationError } from '../errors.js';

/** zod at the boundary. The message lists paths and reasons, never the submitted values. */
export function parse<T extends z.ZodType>(schema: T, value: unknown): z.infer<T> {
  const r = schema.safeParse(value);
  if (!r.success) {
    const problems = r.error.issues.slice(0, 10).map((i) => `${i.path.join('.') || '(root)'}: ${i.message}`);
    throw new ValidationError(problems.join('; '));
  }
  return r.data;
}
