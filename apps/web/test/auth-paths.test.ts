import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { AFTER_SIGN_OUT_PATH, SIGN_IN_PATH, SIGN_UP_PATH } from "../lib/auth-paths";

const app = (p: string) => new URL(`../app${p}`, import.meta.url);

test("Clerk's sign-in and sign-up paths point at our own pages", () => {
  assert.ok(existsSync(app(`${SIGN_IN_PATH}/[[...sign-in]]/page.tsx`)));
  assert.ok(existsSync(app(`${SIGN_UP_PATH}/[[...sign-up]]/page.tsx`)));
  assert.ok(existsSync(app(`${AFTER_SIGN_OUT_PATH}page.tsx`)));
});

test("the paths are set in code, in the middleware and on <ClerkProvider>", () => {
  const proxy = readFileSync(new URL("../proxy.ts", import.meta.url), "utf8");
  assert.match(proxy, /signInUrl: SIGN_IN_PATH,\s+signUpUrl: SIGN_UP_PATH,/);
  const layout = readFileSync(app("/layout.tsx"), "utf8");
  for (const prop of ["signInUrl={SIGN_IN_PATH}", "signUpUrl={SIGN_UP_PATH}", "afterSignOutUrl={AFTER_SIGN_OUT_PATH}"]) {
    assert.ok(layout.includes(prop), prop);
  }
});
