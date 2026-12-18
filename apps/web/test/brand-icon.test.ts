import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { BRAND_ICON_SVG } from "../lib/brand-icon";

test("app/icon.svg is the brand icon from lib/brand-icon.ts", () => {
  assert.equal(readFileSync(new URL("../app/icon.svg", import.meta.url), "utf8"), BRAND_ICON_SVG);
});

test("the default Next.js favicon.ico is gone (it would be linked next to our icon)", () => {
  assert.ok(!existsSync(new URL("../app/favicon.ico", import.meta.url)));
});
