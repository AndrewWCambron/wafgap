/** API error bodies → typed errors. Pure: tested in test/api-errors.test.ts. */
import { ApiErrorSchema, type ApiErrorCode } from "@wafgap/shared";

export class ApiError extends Error {
  override readonly name = "ApiError";
  constructor(
    readonly status: number,
    readonly code: ApiErrorCode | "unexpected_response",
    message: string,
    /** Seconds, from Retry-After on 429. */
    readonly retryAfter: number | null = null,
  ) {
    super(message);
  }
}

/** The API's own message when the body has its error shape; a fixed one otherwise (never raw text). */
export function toApiError(status: number, body: unknown, retryAfterHeader: string | null = null): ApiError {
  const retry = retryAfterHeader && /^\d{1,6}$/.test(retryAfterHeader) ? Number(retryAfterHeader) : null;
  const parsed = ApiErrorSchema.safeParse(body);
  if (parsed.success) return new ApiError(status, parsed.data.error.code, parsed.data.error.message, retry);
  return new ApiError(status, "unexpected_response", `The API returned an unexpected response (HTTP ${status}).`, retry);
}
