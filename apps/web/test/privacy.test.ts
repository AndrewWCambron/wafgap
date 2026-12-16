import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { PRIVACY_MD } from "../content/privacy";
import { parseInline, parseMarkdown } from "../lib/markdown";

test("the /privacy page shows the current PRIVACY.md (run pnpm --filter @wafgap/web gen:privacy)", () => {
  assert.equal(PRIVACY_MD, readFileSync(new URL("../../../PRIVACY.md", import.meta.url), "utf8"));
});

test("markdown: headings, paragraphs, lists and tables", () => {
  const b = parseMarkdown("# T\n\nline one\nline two\n\n- a\n- **b**\n\n| H1 | H2 |\n|---|---|\n| x | `y` |\n");
  assert.deepEqual(b.map((x) => x.t), ["heading", "paragraph", "list", "table"]);
  assert.deepEqual(b[1], { t: "paragraph", content: [{ t: "text", v: "line one line two" }] });
  assert.deepEqual(b[3], { t: "table", head: [[{ t: "text", v: "H1" }], [{ t: "text", v: "H2" }]], rows: [[[{ t: "text", v: "x" }], [{ t: "code", v: "y" }]]] });
});

test("SECURITY: markdown links only to https: and mailto:", () => {
  assert.deepEqual(parseInline("[a](https://x.example/p)"), [{ t: "link", v: "a", href: "https://x.example/p" }]);
  assert.deepEqual(parseInline("[m](mailto:privacy@wafgap.com)"), [{ t: "link", v: "m", href: "mailto:privacy@wafgap.com" }]);
  for (const href of ["javascript:alert(1)", "javascript:alert`1`", "JAVASCRIPT:x", "http://x.example", "data:text/html,x", "/relative", "//evil.example"]) {
    const out = parseInline(`[x](${href})`);
    assert.ok(!out.some((i) => i.t === "link"), `no link for ${href}`);
  }
});

test("PRIVACY.md parses: every block renders and every link is allowed", () => {
  const blocks = parseMarkdown(PRIVACY_MD);
  assert.ok(blocks.length > 20);
  const raw = [...PRIVACY_MD.matchAll(/\]\(([^)\s]+)\)/g)].map((m) => m[1]);
  assert.ok(raw.every((h) => h!.startsWith("https://") || h!.startsWith("mailto:")), "PRIVACY.md links must be https: or mailto: (relative ones would be dropped)");
});

test("PRIVACY.md: no raw markdown left in rendered text (formatting doesn't nest)", () => {
  for (const b of parseMarkdown(PRIVACY_MD)) {
    const inl = b.t === "list" ? b.items.flat() : b.t === "table" ? [...b.head, ...b.rows.flat()].flat() : b.content;
    for (const i of inl) assert.ok(!/\]\(|\*\*/.test(i.v), `raw markdown in: ${i.v}`);
  }
});
