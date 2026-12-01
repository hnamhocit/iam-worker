import { test, expect } from "bun:test";
import crypto from "node:crypto";
import { hashClientSecret, verifyCredential } from "../src/security/credentials";
import { adminClientDTO, publicClientDTO, assertClientWrite } from "../src/security/clients";
import { hasGlobalAdminMembership } from "../src/security/admin";

test("versioned credential verification rejects stored material and legacy formats", async () => {
  const secret = crypto.randomBytes(32).toString("hex");
  const stored = await hashClientSecret(secret);
  expect(await verifyCredential(secret, stored)).toBe(true);
  expect(await verifyCredential(stored, stored)).toBe(false);
  expect(await verifyCredential("wrong", stored)).toBe(false);
  expect(await verifyCredential(secret, stored.slice(10))).toBe(false);
  expect(await verifyCredential(secret, secret)).toBe(false);
});
test("DTOs exclude credential material, including unexpected DB fields", () => {
  const row = { id: "test", name: "test", app_secret: "sensitive", client_secret_hash: "sensitive", private_key: "sensitive" };
  for (const dto of [adminClientDTO(row), publicClientDTO(row)]) {
    expect(Object.keys(dto).some(key => /secret|hash|key/.test(key))).toBe(false);
  }
});
test("missing or altered security columns cannot pass registration validation", async () => {
  const row = { id: "test", status: "active", is_internal: false, client_type: "confidential", app_secret: await hashClientSecret("synthetic"), redirect_uris: ["https://example.test/cb"] };
  assertClientWrite(row, row);
  for (const field of ["app_secret", "client_type", "status", "is_internal", "redirect_uris"]) {
    const partial = { ...row }; delete partial[field];
    expect(() => assertClientWrite(partial, row)).toThrow();
  }
  expect(() => assertClientWrite({ ...row, is_internal: true }, row)).toThrow();
});
test("membership requires verified normal user and global admin DB record; errors fail closed", async () => {
  let rows = []; let error = null;
  const db = { auth: { admin: { getUserById: async id => ({ data: { user: { id, role: "authenticated" } }, error: null }) } },
    from(table) { const q = { select: () => q, eq: () => q, is: () => q, in: () => q,
      then: (resolve,reject) => Promise.resolve({ data: table === "iam_user_roles" ? rows.filter(r=>r.app_id===null)
        : table === "iam_roles" ? [{id:"admin",app_id:null}] : [], error }).then(resolve,reject) }; return q; } };
  const user = { id: "verified-user", role: "authenticated" };
  expect(await hasGlobalAdminMembership(db, null)).toBe(false);
  expect(await hasGlobalAdminMembership(db, { ...user, is_anonymous: true })).toBe(false);
  expect(await hasGlobalAdminMembership(db, user)).toBe(false);
  rows = [{ role_id: "admin", app_id: "other-app" }];
  expect(await hasGlobalAdminMembership(db, user)).toBe(false);
  rows = [{ role_id: "admin", app_id: null }];
  expect(await hasGlobalAdminMembership(db, user)).toBe(true);
  error = { message: "unavailable" };
  await expect(hasGlobalAdminMembership(db, user)).rejects.toThrow();
});
