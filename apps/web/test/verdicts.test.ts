import { test } from "node:test";
import assert from "node:assert/strict";
import { VerdictValueSchema } from "@wafgap/shared";
import { exposureBadge, verdictBadge } from "../lib/verdicts";
import { blobUrl } from "../lib/github";

test("every verdict has a text label and its colour", () => {
  const colours = { likely_exposed: "red", unclear: "amber", likely_handled: "green", not_applicable: "zinc" } as const;
  for (const v of VerdictValueSchema.options) {
    const b = verdictBadge(v);
    assert.ok(b.label.length > 3, v);
    assert.match(b.className, new RegExp(`bg-${colours[v]}-`), v);
  }
  assert.equal(verdictBadge(null).label, "Not analyzed yet");
  assert.equal(exposureBadge("exposed").label, "Exposed: upgrade");
  assert.equal(exposureBadge(null).label, "Not checked yet");
  assert.equal(exposureBadge("made_up").label, "Not checked yet");
});

const SHA = "a".repeat(40);

test("GitHub line links: built only from a valid repo, commit, path and lines", () => {
  assert.equal(blobUrl("acme/shop", SHA, "src/routes/users.js", 10, 20), `https://github.com/acme/shop/blob/${SHA}/src/routes/users.js#L10-L20`);
  assert.equal(blobUrl("acme/shop", SHA, "src/a b#.js", 3, 3), `https://github.com/acme/shop/blob/${SHA}/src/a%20b%23.js#L3`);
  const bad: Array<Parameters<typeof blobUrl>> = [
    ["acme/shop", null, "a.js", 1, 2],
    ["acme/shop", "main", "a.js", 1, 2],
    ["acme/..", SHA, "a.js", 1, 2],
    ["acme/shop/x", SHA, "a.js", 1, 2],
    ["acme/shop", SHA, "../../evil", 1, 2],
    ["acme/shop", SHA, "/etc/passwd", 1, 2],
    ["acme/shop", SHA, "a\\b.js", 1, 2],
    ["acme/shop", SHA, "a.js", 0, 2],
    ["acme/shop", SHA, "a.js", 5, 2],
    ["acme/shop", SHA, "a.js", 1.5, 2],
  ];
  for (const args of bad) assert.equal(blobUrl(...args), null, JSON.stringify(args));
});
