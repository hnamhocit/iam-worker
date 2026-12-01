import { test, expect, afterAll } from "bun:test";
import app from "../src/index";
import { signAccessToken } from "../src/utils/jwt";
let identity, memberships, definitions, grants, failure;
const subject = "00000000-0000-4000-8000-000000000010";
const originalFetch = globalThis.fetch;
const originalEnv = { ...process.env };
const env = { NEXT_PUBLIC_SUPABASE_URL: "https://security-runtime.test", SUPABASE_SERVICE_ROLE_KEY: "fixture-service-key",
  VNTEZ_JWT_ISSUER: "https://issuer.test", VNTEZ_JWT_SECRET: "fixture-signing-key-32-bytes-minimum-required" };

function reset() {
  identity = { id: subject, role: "authenticated", email: "hnamhocit@gmail.com", user_metadata: { role: "admin" } };
  memberships = [{ role_id: "admin", app_id: null }, {role_id:"app-a:reader",app_id:"app-a"}];
  definitions = [{id:"admin",app_id:null},{id:"app-a:reader",app_id:"app-a"}];
  grants = [{role_id:"admin",permission:"*:*"},{role_id:"app-a:reader",permission:"files:read:self"}];
  failure = null;
}
reset();
globalThis.fetch = async (input, init = {}) => {
  const url = new URL(typeof input === "string" ? input : input.url || String(input));
  if (url.hostname !== "security-runtime.test") throw new Error("Unexpected network");
  const json = (data,status=200) => Response.json(data,{status});
  if (url.pathname.startsWith("/auth/v1/admin/users/")) return failure === "identity" ? json({message:"fixture unavailable"},400) : identity ? json(identity) : json({message:"missing user"},404);
  const table = url.pathname.split("/").pop();
  if (failure === table) return json({message:"fixture unavailable"},400);
  if (table === "apps") return json({id:"app-a",status:"active",client_type:"public"});
  const rows = table === "iam_user_roles" ? memberships : table === "iam_roles" ? definitions : grants;
  const scope = url.searchParams.get("app_id");
  const ids = url.searchParams.get(table === "iam_roles" ? "id" : "role_id");
  return json(rows.filter(r => (!scope || (scope === "is.null" ? r.app_id === null : r.app_id === scope.slice(3))) &&
    (!ids || ids.includes(r.id || r.role_id))));
};
afterAll(() => { globalThis.fetch = originalFetch; process.env = originalEnv; });
async function request(audience="app-a") {
  const {accessToken}=await signAccessToken(env,{userId:subject,clientId:"app-a"});
  return app.request(`/oauth/userinfo?app_id=${audience}`,{headers:{Authorization:`Bearer ${accessToken}`}},env);
}

test("HTTP UserInfo excludes global wildcard and email elevation, and prevents caching", async () => {
  reset(); const response = await request(); expect(response.status).toBe(200);
  const result = await response.json(); expect(result.roles).toEqual(["reader"]); expect(result.permissions).toEqual(["files:read:self"]);
  expect(response.headers.get("Cache-Control")).toBe("no-store");
  memberships = [{role_id:"admin",app_id:null}];
  expect((await (await request()).json()).roles).toEqual([]);
});
test("HTTP UserInfo denies revoked/deleted/anonymous identities and fails closed on outages", async () => {
  for (const value of [null, { id:subject,role:"authenticated",banned_until:new Date(Date.now()+60000).toISOString() },
    {id:subject,role:"authenticated",deleted_at:new Date().toISOString()}, {id:subject,role:"authenticated",is_anonymous:true}]) {
    reset(); identity = value; expect((await request()).status).toBe(401);
  }
  for (const table of ["identity","iam_user_roles","iam_roles","iam_role_permissions"]) {
    reset();failure=table;const response=await request();expect(response.status).toBe(503);
    expect((await response.json()).error).toBe("temporarily_unavailable");
  }
});
test("HTTP UserInfo cannot borrow unscoped role definitions or override audience", async () => {
  reset(); definitions[1].app_id = null; expect((await request()).status).toBe(503);
  reset();expect((await request("app-b")).status).toBe(401);
});
