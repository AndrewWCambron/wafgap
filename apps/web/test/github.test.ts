import { test } from "node:test";
import assert from "node:assert/strict";
import { installUrl, isGitHubAuthorizeUrl, parseCallbackParams } from "../lib/github";

test("install URL only from a valid slug", () => {
  assert.equal(installUrl("wafgap-dev"), "https://github.com/apps/wafgap-dev/installations/new");
  for (const bad of ["", "../evil", "a/b", "Wafgap", "x".repeat(40), "a?b"]) assert.throws(() => installUrl(bad));
});

test("SECURITY: the setup redirect only goes to GitHub's sign-in page", () => {
  assert.ok(isGitHubAuthorizeUrl("https://github.com/login/oauth/authorize?client_id=Iv23&state=x"));
  for (const bad of [
    "http://github.com/login/oauth/authorize",
    "https://github.com.evil.example/login/oauth/authorize",
    "https://evil.example/login/oauth/authorize",
    "https://github.com@evil.example/login/oauth/authorize",
    "https://user:pw@github.com/login/oauth/authorize",
    "https://github.com/login/oauth/authorize/../../evil",
    "https://github.com:8443/login/oauth/authorize",
    "javascript:alert(1)",
    "/login/oauth/authorize",
    "not a url",
  ]) {
    assert.equal(isGitHubAuthorizeUrl(bad), false, bad);
  }
});

test("callback parameters: GitHub's shape only", () => {
  assert.deepEqual(parseCallbackParams({ code: "abc123", state: "p.s" }), { code: "abc123", state: "p.s" });
  assert.deepEqual(parseCallbackParams({ error: "access_denied" }), { error: "access_denied" });
  assert.deepEqual(parseCallbackParams({ error: "<script>" }), { error: "unknown_error" });
  for (const bad of [{}, { code: "abc" }, { state: "s" }, { code: ["a", "b"], state: "s" }, { code: "a b", state: "s" }, { code: "a", state: "x".repeat(601) }]) {
    assert.equal(parseCallbackParams(bad), null, JSON.stringify(bad));
  }
});
