/**
 * HTTP retry policy shared by every upstream client (Cloudflare, GitHub, LLM):
 * exponential backoff with full jitter, at most 5 attempts, retry only on 429 / 5xx / network
 * errors, and respect Retry-After. Pure apart from the injected sleep/random/now.
 */

export interface RetryOptions {
  /** Total attempts including the first. Default 5. */
  maxAttempts?: number;
  /** Backoff base in ms: the cap for retry n is min(capMs, baseMs * 2^n). Default 500. */
  baseMs?: number;
  /** Upper bound for one computed backoff. Default 20 000. */
  capMs?: number;
  /** A Retry-After longer than this stops retrying (we won't sleep through a Lambda). Default 60 000. */
  maxRetryAfterMs?: number;
  sleep?: (ms: number) => Promise<void>;
  /** Returns [0, 1). Injected for deterministic tests. */
  random?: () => number;
  /** Epoch ms, for HTTP-date Retry-After values. */
  now?: () => number;
}

const defaultSleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

export function isRetryableStatus(status: number): boolean {
  return status === 429 || (status >= 500 && status <= 599);
}

/** Retry-After as ms: delta-seconds or an HTTP date. Null when absent or unparseable. */
export function parseRetryAfter(value: string | null | undefined, nowMs: number): number | null {
  if (!value) return null;
  const trimmed = value.trim();
  if (/^\d+$/.test(trimmed)) return Number(trimmed) * 1000;
  const at = Date.parse(trimmed);
  if (Number.isNaN(at)) return null;
  return Math.max(0, at - nowMs);
}

/** Full-jitter backoff for retry number `retry` (0 = first retry). */
export function backoffMs(retry: number, opts: { baseMs: number; capMs: number; random: () => number }) {
  const ceiling = Math.min(opts.capMs, opts.baseMs * 2 ** retry);
  return Math.floor(opts.random() * ceiling);
}

/**
 * Calls `doFetch` until it returns a non-retryable response or attempts run out.
 * Returns the last Response (the caller checks `ok`). Network errors (rejections) are
 * retried too; the last one is rethrown.
 */
export async function fetchWithRetry(
  doFetch: () => Promise<Response>,
  options: RetryOptions = {},
): Promise<Response> {
  const maxAttempts = options.maxAttempts ?? 5;
  const baseMs = options.baseMs ?? 500;
  const capMs = options.capMs ?? 20_000;
  const maxRetryAfterMs = options.maxRetryAfterMs ?? 60_000;
  const sleep = options.sleep ?? defaultSleep;
  const random = options.random ?? Math.random;
  const now = options.now ?? Date.now;

  for (let attempt = 1; ; attempt++) {
    const isLast = attempt >= maxAttempts;
    let res: Response;
    try {
      res = await doFetch();
    } catch (err) {
      if (isLast) throw err;
      await sleep(backoffMs(attempt - 1, { baseMs, capMs, random }));
      continue;
    }
    if (!isRetryableStatus(res.status) || isLast) return res;

    let delay = backoffMs(attempt - 1, { baseMs, capMs, random });
    const retryAfter = parseRetryAfter(res.headers.get('retry-after'), now());
    if (retryAfter !== null) {
      if (retryAfter > maxRetryAfterMs) return res;
      delay = Math.max(delay, retryAfter);
    }
    // Free the connection before retrying.
    await res.body?.cancel().catch(() => {});
    await sleep(delay);
  }
}
