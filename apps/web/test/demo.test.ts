import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { DEMO_FINDINGS, demoFinding, requestLine } from "../lib/demo";

test("demo data: unique slugs, exposed first, both outcomes and an injection attempt shown", () => {
  assert.equal(new Set(DEMO_FINDINGS.map((f) => f.slug)).size, DEMO_FINDINGS.length);
  const verdicts = DEMO_FINDINGS.map((f) => f.verdict);
  assert.equal(verdicts[0], "likely_exposed");
  assert.ok(verdicts.lastIndexOf("likely_exposed") < verdicts.indexOf("likely_handled"));
  const injected = DEMO_FINDINGS.filter((f) => f.injectionSuspected);
  assert.ok(injected.length > 0 && injected.every((f) => f.verdict === "likely_exposed"));
});

test("SECURITY: the public demo data has no secrets, account ids, emails, IPs or real hosts", () => {
  const raw = readFileSync(new URL("../lib/demo-findings.json", import.meta.url), "utf8");
  for (const [what, re] of Object.entries({
    "token or key": /(cfut_|sk-|ghs_|ghp_|rk_|whsec_|AKIA)[A-Za-z0-9_-]{8,}|BEGIN [A-Z ]*PRIVATE KEY/,
    "long hex id": /\b[0-9a-f]{32,}\b/i,
    uuid: /\b[0-9a-f]{8}-[0-9a-f]{4}-/i,
    "AWS account id": /\b\d{12}\b/,
    email: /[\w.+-]+@[\w-]+\.\w+/,
    "IP address": /\b\d{1,3}(\.\d{1,3}){3}\b/,
    host: /https?:\/\/|wafgap\.com|hooks\.slack/i,
    "local path": /\/home\/|\/Users\//,
  }))
    assert.doesNotMatch(raw, re, what);
});

test("SECURITY: the demo pages never touch the API or a session", () => {
  for (const f of ["../lib/demo.ts", "../app/demo/page.tsx", "../app/demo/parts.tsx", "../app/demo/[slug]/page.tsx"])
    assert.doesNotMatch(readFileSync(new URL(f, import.meta.url), "utf8"), /lib\/api"|@clerk|dangerouslySetInnerHTML/, f);
});

test("lookup and request line", () => {
  assert.equal(demoFinding("nope"), undefined);
  assert.equal(demoFinding("__proto__"), undefined);
  assert.equal(demoFinding(DEMO_FINDINGS[0]!.slug), DEMO_FINDINGS[0]);
  const r = { method: "GET", path: "/a", query: null, ruleDescription: "x" };
  assert.equal(requestLine(r), "/a");
  assert.equal(requestLine({ ...r, query: "q=1" }), "/a?q=1");
});
