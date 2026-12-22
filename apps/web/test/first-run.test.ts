import { test } from "node:test";
import assert from "node:assert/strict";
import type { ProjectCoverage } from "@wafgap/shared";
import { firstRunNotice, scanInProgress } from "../lib/first-run";

const now = new Date("2031-05-10T12:00:00.000Z");
const scan = (status: "queued" | "running" | "succeeded" | "failed", minutesAgo = 1) => ({ status, createdAt: new Date(now.getTime() - minutesAgo * 60_000).toISOString() });
const coverage = (total: number, unmatched: number, routes = 3): ProjectCoverage => ({
  windowDays: 7,
  blockedRequests: { total, unmatched },
  discovery: { checkedAt: now.toISOString(), commitSha: "d".repeat(40), routes: { express: routes, nextjs: 0 }, detected: [] },
});
const notice = (latestScan: ReturnType<typeof scan> | undefined, c: ProjectCoverage | null) => firstRunNotice({ latestScan, coverage: c, now });

test("a scan is in progress only while queued or running, and not once stale", () => {
  assert.equal(scanInProgress(undefined, now), false);
  assert.equal(scanInProgress(scan("queued"), now), true);
  assert.equal(scanInProgress(scan("running", 14), now), true);
  assert.equal(scanInProgress(scan("queued", 15), now), false, "a crashed job must not refresh forever");
  assert.equal(scanInProgress(scan("succeeded"), now), false);
});

test("scanning and failed win over the counts", () => {
  assert.equal(notice(scan("running"), coverage(0, 0)).scanning, true);
  assert.match(notice(scan("failed"), coverage(0, 0)).title, /failed/);
});

test("explains an empty list after a successful scan", () => {
  assert.match(notice(scan("succeeded"), coverage(0, 0)).title, /No blocked requests/);
  assert.match(notice(scan("succeeded"), coverage(9, 9, 0)).title, /No routes/);
  assert.match(notice(scan("succeeded"), coverage(1240, 1240)).body, /^All 1,240 blocked requests in the last 7 days/);
  assert.match(notice(scan("succeeded"), coverage(1, 1)).body, /^The 1 blocked request /);
  assert.equal(notice(scan("succeeded"), coverage(9, 4)).title, "No findings yet");
});

test("claims nothing about traffic when it doesn't know: no scan, a stale one, or no coverage", () => {
  for (const n of [notice(undefined, coverage(0, 0)), notice(scan("queued", 60), coverage(0, 0)), notice(scan("succeeded"), null)]) {
    assert.equal(n.title, "No findings yet");
    assert.equal(n.scanning, false);
  }
});
