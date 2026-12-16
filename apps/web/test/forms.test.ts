import { test } from "node:test";
import assert from "node:assert/strict";
import { cloudflareCheckBody, createProjectBody, formatWait, isDeleteAccountConfirmed, isUuid, parseHostnames, updateProjectBody } from "../lib/forms";

const TOKEN = "cfut_SECRETTOKEN_0123456789abcdef";
const form = (o: Record<string, string>) => ({ get: (k: string) => (k in o ? o[k]! : null) });

test("hostnames: lines or commas, lowercased by the schema, blanks dropped", () => {
  assert.deepEqual(parseHostnames(" a.example.com,\nB.example.com\n\n c.example.com "), ["a.example.com", "B.example.com", "c.example.com"]);
  const r = createProjectBody(form({ name: "Shop", installationId: "42", repo: "acme/shop", hostnames: "Shop.Example.com", zoneId: "A".repeat(32), apiToken: ` ${TOKEN} ` }));
  assert.ok(r.ok);
  assert.deepEqual(r.body.hostnames, ["shop.example.com"]);
  assert.equal(r.body.cloudflare.zoneId, "a".repeat(32));
  assert.equal(r.body.cloudflare.apiToken, TOKEN);
});

test("SECURITY: validation messages name fields, never values (the token is one)", () => {
  const bad = createProjectBody(form({ name: "", installationId: "x", repo: "../x", hostnames: "https://x.com", zoneId: TOKEN, apiToken: `${TOKEN} space` }));
  assert.equal(bad.ok, false);
  assert.ok(!bad.ok && !bad.message.includes(TOKEN) && /zoneId|apiToken|hostnames|name/.test(bad.message));
  const check = cloudflareCheckBody(form({ zoneId: "zone", apiToken: `${TOKEN} x` }));
  assert.ok(!check.ok && !check.message.includes(TOKEN));
});

test("settings: only fields present are sent; remove clears the webhook", () => {
  assert.deepEqual(updateProjectBody(form({ name: "New", pollEnabledShown: "1", pollEnabled: "on" })), { ok: true, body: { name: "New", pollEnabled: true } });
  assert.deepEqual(updateProjectBody(form({ name: "New", pollEnabledShown: "1" })), { ok: true, body: { name: "New", pollEnabled: false } }, "unticked = off");
  assert.deepEqual(updateProjectBody(form({ name: "New", githubIssuesEnabledShown: "1" })), { ok: true, body: { name: "New", githubIssuesEnabled: false } }, "issues unticked = off");
  assert.deepEqual(updateProjectBody(form({ name: "New", githubIssuesEnabledShown: "1", githubIssuesEnabled: "on" })), { ok: true, body: { name: "New", githubIssuesEnabled: true } });
  assert.deepEqual(updateProjectBody(form({ name: "New", pollEnabled: "on" })), { ok: true, body: { name: "New" } }, "not shown = unchanged");
  assert.deepEqual(updateProjectBody(form({ removeSlack: "on", slackWebhookUrl: "" })), { ok: true, body: { slackWebhookUrl: null } });
  assert.deepEqual(updateProjectBody(form({ slackWebhookUrl: " https://hooks.slack.com/services/T0/B0/x " })), { ok: true, body: { slackWebhookUrl: "https://hooks.slack.com/services/T0/B0/x" } });
  assert.equal(updateProjectBody(form({ slackWebhookUrl: "https://evil.example/hooks.slack.com/services/x" })).ok, false);
  assert.equal(updateProjectBody(form({})).ok, false, "nothing to update");
});

test("ids from the URL must be UUIDs before they reach an API path", () => {
  assert.ok(isUuid("8f14e45f-ceea-467f-a7e5-3a1b2c3d4e5f"));
  for (const bad of ["../github/installations", "8f14e45f-ceea-467f-a7e5-3a1b2c3d4e5f/scans", "", undefined, ["x"]]) assert.equal(isUuid(bad), false);
});

test("wait times read naturally", () => {
  assert.equal(formatWait(null), "a moment");
  assert.equal(formatWait(45), "45 seconds");
  assert.equal(formatWait(540), "9 minutes");
});

test("account deletion needs the exact phrase", () => {
  assert.equal(isDeleteAccountConfirmed(form({ confirm: "delete my account" })), true);
  assert.equal(isDeleteAccountConfirmed(form({ confirm: "  Delete My Account " })), true, "case and outer spaces don't matter");
  for (const v of ["delete", "delete my  account", "delete my account!", ""]) assert.equal(isDeleteAccountConfirmed(form({ confirm: v })), false, v);
  assert.equal(isDeleteAccountConfirmed(form({})), false);
});
