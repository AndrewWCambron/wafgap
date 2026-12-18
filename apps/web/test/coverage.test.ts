import { test } from "node:test";
import assert from "node:assert/strict";
import type { ProjectCoverage } from "@wafgap/shared";
import { coverageNotice } from "../lib/coverage";

const discovery = (over: Partial<NonNullable<ProjectCoverage["discovery"]>> = {}) => ({
  checkedAt: "2031-05-10T12:00:00.000Z",
  commitSha: "d".repeat(40),
  routes: { express: 0, nextjs: 0 },
  detected: [],
  ...over,
});
const coverage = (d: ProjectCoverage["discovery"], unmatched = 0): ProjectCoverage => ({
  windowDays: 7,
  blockedRequests: { total: unmatched + 5, unmatched },
  discovery: d,
});
const django = { id: "django", name: "Django", supported: false };

test("no notice before the worker has read the repo, or when routes were found (whatever went unmatched)", () => {
  assert.equal(coverageNotice(coverage(null, 40), "o/r"), null);
  assert.equal(coverageNotice(coverage(discovery({ routes: { express: 3, nextjs: 0 } }), 900), "o/r"), null);
  assert.equal(coverageNotice(coverage(discovery({ routes: { express: 0, nextjs: 1 } })), "o/r"), null);
});

test("no routes and an unsupported framework: names it, and counts what went unanalyzed", () => {
  const n = coverageNotice(coverage(discovery({ detected: [django] }), 1240), "acme/shop")!;
  assert.equal(n.title, "No routes WAFGap can analyze in acme/shop");
  assert.deepEqual(n.lines, [
    "It looks like Django. WAFGap supports Express and Next.js today.",
    "1,240 blocked requests in the last 7 days matched no route, so they weren't analyzed. They're still listed under Blocked requests.",
  ]);
  const two = coverageNotice(coverage(discovery({ detected: [django, { id: "go", name: "Go", supported: false }, { id: "rust", name: "Rust", supported: false }] }), 1), "o/r")!;
  assert.equal(two.lines[0], "It looks like Django, Go and Rust. WAFGap supports Express and Next.js today.");
  assert.match(two.lines[1]!, /^1 blocked request .* so it wasn't analyzed/);
});

test("no routes in a supported framework, or nothing recognized", () => {
  const next = coverageNotice(coverage(discovery({ detected: [{ id: "nextjs", name: "Next.js", supported: true }] })), "o/r")!;
  assert.match(next.lines[0]!, /^It looks like Next\.js, but no routes were found/);
  assert.equal(next.lines.length, 1, "no unmatched line when nothing went unmatched");
  const unknown = coverageNotice(coverage(discovery()), "o/r")!;
  assert.match(unknown.lines[0]!, /couldn't tell which framework/);
});
