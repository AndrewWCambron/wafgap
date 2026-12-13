import { test } from "node:test";
import assert from "node:assert/strict";
import { ApiError, toApiError } from "../lib/api-errors";

test("API error bodies keep their code and message", () => {
  const e = toApiError(409, { error: { code: "conflict", message: "Project limit reached (10)." } });
  assert.ok(e instanceof ApiError);
  assert.deepEqual([e.status, e.code, e.message, e.retryAfter], [409, "conflict", "Project limit reached (10).", null]);
});

test("429 carries Retry-After seconds; junk values are ignored", () => {
  const body = { error: { code: "rate_limited", message: "One manual scan per 10 minutes." } };
  assert.equal(toApiError(429, body, "540").retryAfter, 540);
  assert.equal(toApiError(429, body, "Wed, 21 Oct 2026 07:28:00 GMT").retryAfter, null);
  assert.equal(toApiError(429, body, "-1").retryAfter, null);
});

test("anything else becomes a fixed message: upstream text never reaches the page", () => {
  for (const body of [null, "<html>proxy error SECRET</html>", { error: "x" }, { error: { code: "made_up", message: "m" } }]) {
    const e = toApiError(502, body);
    assert.equal(e.code, "unexpected_response");
    assert.equal(e.message, "The API returned an unexpected response (HTTP 502).");
  }
});
