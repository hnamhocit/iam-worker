import { test, expect } from "bun:test";
import { readFileSync, existsSync } from "node:fs";
test.skipIf(!existsSync(new URL("../../iam-web/src/lib/security/identity.ts", import.meta.url)))("independently deployed IAM runtimes carry identical identity, scope, admin and exchange policies", () => {
  for (const file of ["identity.ts","permissions.ts","userinfo.ts","admin.ts","exchange.ts"]) {
    expect(readFileSync(new URL(`../src/security/${file}`,import.meta.url),"utf8"))
      .toBe(readFileSync(new URL(`../../iam-web/src/lib/security/${file}`,import.meta.url),"utf8"));
  }
});
