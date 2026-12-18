// Copies the repo's PRIVACY.md and TERMS.md into the web app as TS modules, so /privacy and
// /terms need no file access at runtime. Run after editing either: pnpm --filter @wafgap/web gen:legal
// (test/legal.test.ts fails while a copy is stale.)
import { readFileSync, writeFileSync } from "node:fs";
for (const [file, out, name] of [
  ["PRIVACY.md", "privacy.ts", "PRIVACY_MD"],
  ["TERMS.md", "terms.ts", "TERMS_MD"],
]) {
  const md = readFileSync(new URL(`../../../${file}`, import.meta.url), "utf8");
  writeFileSync(
    new URL(`../content/${out}`, import.meta.url),
    `// Generated from /${file} by scripts/gen-legal.mjs. Don't edit by hand.\nexport const ${name} = ${JSON.stringify(md)};\n`,
  );
}
