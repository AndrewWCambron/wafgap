/** API contracts shared by web and backend (M3). */
import { z } from 'zod';

export const API_ERROR_CODES = [
  'unauthorized',
  'not_found',
  'validation_error',
  'bad_request',
  'payload_too_large',
  'upstream_error',
  'internal_error',
] as const;
export type ApiErrorCode = (typeof API_ERROR_CODES)[number];

export const ApiErrorSchema = z.object({
  error: z.object({ code: z.enum(API_ERROR_CODES), message: z.string() }),
});
export type ApiError = z.infer<typeof ApiErrorSchema>;

export const MeResponseSchema = z.object({
  id: z.uuid(),
  githubLogin: z.string().nullable(),
});
export type MeResponse = z.infer<typeof MeResponseSchema>;
