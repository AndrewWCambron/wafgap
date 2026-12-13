import { test } from "node:test";
import assert from "node:assert/strict";
import { eventsApiQuery, filterParams, parseEventFilters } from "../lib/events";

test("valid filters become the API query; days are whole UTC days", () => {
  const { filters, cursor } = parseEventFilters({ path: " /api/search ", attackClass: "sqli", from: "2026-12-01", to: "2026-12-13", cursor: "abc_-1" });
  assert.deepEqual(filters, { path: "/api/search", attackClass: "sqli", from: "2026-12-01", to: "2026-12-13" });
  assert.equal(
    eventsApiQuery(filters, cursor).toString(),
    "limit=50&path=%2Fapi%2Fsearch&attackClass=sqli&since=2026-12-01T00%3A00%3A00.000Z&until=2026-12-13T23%3A59%3A59.999Z&cursor=abc_-1",
  );
  assert.equal(filterParams(filters).toString(), "path=%2Fapi%2Fsearch&attackClass=sqli&from=2026-12-01&to=2026-12-13");
});

test("invalid or unknown values are dropped, never passed through", () => {
  const { filters, cursor } = parseEventFilters({
    path: "api/no-slash",
    attackClass: "drop_tables",
    from: "2026-02-31",
    to: "13/12/2026",
    cursor: "x&limit=1000",
    findingId: "anything",
    limit: "1000",
  });
  assert.deepEqual(filters, {});
  assert.equal(cursor, undefined);
  assert.equal(eventsApiQuery(filters, cursor).toString(), "limit=50");
  assert.deepEqual(parseEventFilters({ path: ["/a", "/b"], attackClass: ["sqli"] }).filters, {}, "repeated params are ignored");
  assert.deepEqual(parseEventFilters({ path: `/${"a".repeat(2048)}` }).filters, {}, "over-long path");
});

test("a range that ends before it starts keeps only the start", () => {
  assert.deepEqual(parseEventFilters({ from: "2026-12-10", to: "2026-12-01" }).filters, { from: "2026-12-10" });
  assert.deepEqual(parseEventFilters({ to: "2026-12-01" }).filters, { to: "2026-12-01" });
});

test("SECURITY: special characters in the path stay inside the path parameter", () => {
  const { filters } = parseEventFilters({ path: "/x?attackClass=xss&cursor=evil#frag" });
  const q = eventsApiQuery(filters, undefined);
  assert.equal(q.get("path"), "/x?attackClass=xss&cursor=evil#frag");
  assert.equal(q.get("attackClass"), null);
  assert.equal(q.get("cursor"), null);
});
