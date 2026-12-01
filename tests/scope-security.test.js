import { hasGlobalAdminMembership } from "../src/security/admin";
import { test, expect } from "bun:test";
import { resolvePermissions } from "../src/security/permissions";
import { resolveUserInfo } from "../src/security/userinfo";
import { requireActiveIdentity } from "../src/security/identity";

function fixture() {
  const state = { user: { id: "user", role: "authenticated", email: "hnamhocit@gmail.com", email_confirmed_at: null,
      user_metadata: { role: "admin", permissions: ["*:*"], name: "Profile" } },
    app: { id: "app-a", status: "active", client_type: "public" },
    memberships: [{ user_id: "user", role_id: "admin", app_id: null }, { user_id: "user", role_id: "app-b:admin", app_id: "app-b" }],
    definitions: [{ id: "admin", app_id: null }, { id: "app-b:admin", app_id: "app-b" }],
    grants: [{ role_id: "admin", permission: "*:*" }, { role_id: "app-b:admin", permission: "secrets:read:all" }],
    fail: null, authError: null, calls: [] };
  const db = { auth: { admin: { async getUserById(id) {
    state.calls.push({ table: "auth", id });
    if (state.fail === "auth-throw") throw new Error("fixture failure");
    return { data: { user: state.user }, error: state.authError };
  } } }, from(table) {
    const filters = []; state.calls.push({ table, filters });
    const q = { select() { return q; }, eq(key,value) { filters.push([key,value]); return q; },
      is(key,value) { filters.push([key,value]); return q; }, in(key,value) { filters.push([key,value]); return q; },
      maybeSingle: async () => state.fail === table ? { data: null, error: {} } : { data: state.app, error: null },
      then(resolve,reject) { return Promise.resolve().then(() => {
        if (state.fail === table) return { data: null, error: {} };
        const rows = table === "iam_user_roles" ? state.memberships : table === "iam_roles" ? state.definitions : state.grants;
        return { data: rows.filter(r => filters.every(([k,v]) => Array.isArray(v) ? v.includes(r[k]) : r[k] === v)), error: null };
      }).then(resolve,reject); } }; return q;
  } };
  return { db, state };
}
async function denied(promise,status) {
  const result = await promise.then(() => null, error => error);
  expect(result?.status).toBe(status);
}
test("email, profile metadata and global admin cannot grant application privileges", async () => {
  const { db, state } = fixture();
  const info = await resolveUserInfo(db, "user", "app-a");
  expect(info.roles).toEqual([]); expect(info.permissions).toEqual([]); expect(info.role).toBeUndefined();
  expect(info.email_verified).toBe(false);
  expect(state.calls.find(c => c.table === "iam_user_roles").filters).toContainEqual(["app_id", "app-a"]);
});
test("application grants bind exact membership IDs and role definition scope", async () => {
  const { db, state } = fixture();
  state.memberships.push({ user_id: "user", role_id: "app-a:reader", app_id: "app-a" });
  state.definitions.push({ id: "app-a:reader", app_id: "app-a" });
  state.grants.push({ role_id: "app-a:reader", permission: "files:read:self" });
  const info = await resolveUserInfo(db, "user", "app-a");
  expect(info.roles).toEqual(["reader"]); expect(info.permissions).toEqual(["files:read:self"]);
  state.definitions.find(r=>r.id === "app-a:reader").app_id = "app-b";
  await denied(resolveUserInfo(db, "user", "app-a"),503);
});
test("global resolution does not inherit application role names or grants", async () => {
  const { db, state } = fixture();
  expect((await resolvePermissions(db,"user",null)).permissions).toEqual(["*:*"]);
  state.memberships = state.memberships.filter(r => r.app_id !== null);
  expect((await resolvePermissions(db,"user",null)).roles).toEqual([]);
  expect((await resolvePermissions(db,"user",null)).permissions).toEqual([]);
});
test("app membership pointing at a global role cannot borrow its permissions", async () => {
  const { db, state } = fixture();
  state.memberships.push({ user_id: "user", role_id: "admin", app_id: "app-a" });
  await denied(resolveUserInfo(db,"user","app-a"),503);
});
test("membership, role and permission failures deny rather than grant defaults", async () => {
  for (const table of ["iam_user_roles", "iam_roles", "iam_role_permissions"]) {
    const { db, state } = fixture(); state.fail = table;
    await denied(resolvePermissions(db,"user",null),503);
  }
  const { db, state } = fixture(); state.definitions = [];
  await denied(resolvePermissions(db,"user",null),503);
});
test("revoked, deleted, anonymous, malformed and mismatched identities fail before authorization", async () => {
  for (const patch of [null, { id: "other" }, { role: "service_role" }, { role: undefined }, { is_anonymous: true },
    { banned_until: new Date(Date.now()+60000).toISOString() }, { banned_until: "malformed" }, { deleted_at: new Date().toISOString() }]) {
    const { db, state } = fixture(); state.user = patch === null ? null : { ...state.user, ...patch };
    await denied(resolveUserInfo(db,"user","app-a"),401);
    expect(state.calls.filter(c=>c.table !== "auth")).toHaveLength(0);
  }
});
test("identity outages cannot reuse JWT profile claims; expiry of a ban permits current identity", async () => {
  const { db, state } = fixture();
  state.authError = { status: 500 }; await denied(requireActiveIdentity(db,"user"),503);
  state.authError = { status: 404 }; await denied(requireActiveIdentity(db,"user"),401);
  state.authError = null; state.fail = "auth-throw"; await denied(requireActiveIdentity(db,"user"),503);
  state.fail = null; state.user.banned_until = new Date(Date.now()-1000).toISOString();
  expect((await requireActiveIdentity(db,"user")).id).toBe("user");
});
test("disabled and non-OAuth applications invalidate UserInfo access", async () => {
  for (const patch of [null,{status:"inactive"},{client_type:null}]) {
    const { db,state } = fixture(); state.app = patch === null ? null : {...state.app,...patch};
    await denied(resolveUserInfo(db,"user","app-a"),401);
  }
  const { db,state } = fixture();state.fail="apps";
  await denied(resolveUserInfo(db,"user","app-a"),503);
});

test("an otherwise valid global-admin session cannot bypass current account revocation", async () => {
  const { db,state } = fixture();
  const sessionUser = {...state.user};
  expect(await hasGlobalAdminMembership(db,sessionUser)).toBe(true);
  state.user.banned_until = new Date(Date.now()+60000).toISOString();
  await denied(hasGlobalAdminMembership(db,sessionUser),401);
  state.user = null;
  await denied(hasGlobalAdminMembership(db,sessionUser),401);
});
