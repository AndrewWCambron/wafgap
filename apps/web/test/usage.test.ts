import { test } from "node:test";
import assert from "node:assert/strict";
import { CODE_TRUNCATED, findingBadge, isAnalyzed, notAnalyzedReason, timeUntil, usageNotes } from "../lib/verdicts";

const NOW = new Date("2031-03-04T19:00:00Z");
const RESET = "2031-03-05T00:00:00.000Z";
const open = { analysisAvailable: true, resetsAt: RESET };
const full = { analysisAvailable: false, resetsAt: RESET };

test("timeUntil: hours, minutes, under a minute", () => {
  assert.equal(timeUntil(RESET, NOW), "5 h");
  assert.equal(timeUntil(RESET, new Date("2031-03-04T23:20:00Z")), "40 min");
  assert.equal(timeUntil(RESET, new Date("2031-03-04T23:59:30Z")), "under a minute");
  assert.equal(timeUntil(RESET, new Date("2031-03-05T00:00:10Z")), "under a minute", "never negative");
});

test("notAnalyzedReason: each note in plain words, never the raw code", () => {
  for (const note of ["cap_reached", "route_not_in_repo", "handler_not_found"]) {
    const r = notAnalyzedReason({ verdict: note === "cap_reached" ? "unclear" : null, analysisNote: note }, open, NOW)!;
    assert.ok(r.startsWith("Not analyzed:"), r);
    assert.ok(!r.includes(note), `raw code ${note} leaked: ${r}`);
  }
  assert.match(notAnalyzedReason({ verdict: "unclear", analysisNote: "cap_reached" }, null, NOW)!, /findings limit.*still counted/);
  assert.equal(notAnalyzedReason({ verdict: null, analysisNote: "something_new" }, null, NOW), "Not analyzed.");
});

test("notAnalyzedReason: waiting depends on whether an analysis can run now", () => {
  assert.equal(notAnalyzedReason({ verdict: null, analysisNote: null }, open, NOW), "Waiting for analysis: it runs after the next scan.");
  assert.equal(notAnalyzedReason({ verdict: null, analysisNote: null }, null, NOW), "Waiting for analysis: it runs after the next scan.");
  assert.match(notAnalyzedReason({ verdict: null, analysisNote: null }, full, NOW)!, /limit is used up.*in 5 h/);
});

test("an over-limit finding is not shown as an 'Unclear' verdict", () => {
  const capped = { verdict: "unclear" as const, analysisNote: "cap_reached" };
  assert.equal(isAnalyzed(capped), false);
  assert.equal(findingBadge(capped).label, "Over findings limit");
  assert.equal(notAnalyzedReason({ verdict: "likely_exposed", analysisNote: null }, full, NOW), null, "analyzed: no reason");
  assert.equal(findingBadge({ verdict: "likely_exposed", analysisNote: null }).label, "Likely exposed");
  assert.equal(findingBadge({ verdict: null, analysisNote: null }).label, "Not analyzed yet");
  assert.equal(findingBadge({ verdict: null, analysisNote: "route_not_in_repo" }).label, "No route in repo");
  const cut = { verdict: "likely_exposed" as const, analysisNote: CODE_TRUNCATED };
  assert.equal(findingBadge(cut).label, "Likely exposed", "cut code still has a verdict");
  assert.equal(notAnalyzedReason(cut, full, NOW), null);
  assert.equal(findingBadge({ verdict: null, analysisNote: "something_new" }).label, "Not analyzed");
});

test("usageNotes: explains waiting, over-limit and unmatched findings; quiet when all is fine", () => {
  const base = { analyses: { used: 3, limit: 20 }, analysisAvailable: true, findings: { limit: 100, overLimit: 0, noRouteInRepo: 0, waiting: 0 } };
  assert.deepEqual(usageNotes(base), []);
  assert.deepEqual(usageNotes({ ...base, findings: { ...base.findings, waiting: 1 } }), ["1 finding is waiting for analysis after the next scan."]);
  assert.match(usageNotes({ ...base, analyses: { used: 20, limit: 20 }, analysisAvailable: false, findings: { ...base.findings, waiting: 4 } })[0]!, /^4 findings are waiting: this project's analyses for today are used up/);
  assert.match(usageNotes({ ...base, analysisAvailable: false, findings: { ...base.findings, waiting: 2 } })[0]!, /analysis capacity/);
  const n = usageNotes({ ...base, findings: { ...base.findings, overLimit: 3, noRouteInRepo: 1 } });
  assert.deepEqual(n, ["3 findings are over the limit of 100 and won't be analyzed. Their blocked requests are still counted.", "1 finding has no matching route in the repository."]);
});
