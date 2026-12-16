// Copies the repo's PRIVACY.md into the web app as a TS module, so /privacy needs no file access
// at runtime. Run after editing PRIVACY.md: pnpm --filter @wafgap/web gen:privacy
// (test/privacy.test.ts fails while the copy is stale.)
import { readFileSync, writeFileSync } from "node:fs";
const md = readFileSync(new URL("../../../PRIVACY.md", import.meta.url), "utf8");
writeFileSync(
  new URL("../content/privacy.ts", import.meta.url),
  `// Generated from /PRIVACY.md by scripts/gen-privacy.mjs. Don't edit by hand.\nexport const PRIVACY_MD = ${JSON.stringify(md)};\n`,
);
