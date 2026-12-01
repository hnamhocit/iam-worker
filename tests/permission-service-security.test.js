import { test, expect, afterAll } from "bun:test";
import { PermissionService } from "../src/services/permission.service";
const original = globalThis.fetch;
const env = { NEXT_PUBLIC_SUPABASE_URL: "https://permission-service.test", SUPABASE_SERVICE_ROLE_KEY: "fixture-service" };
let failed, writes;
function fixture() {
  failed = false; writes = 0;
  globalThis.fetch = async (input,init={}) => {
    const url = new URL(String(input));
    if (url.hostname !== "permission-service.test") throw new Error("Unexpected request");
    if (init.method && init.method !== "GET") { writes++; return Response.json(null); }
    if (url.pathname.startsWith("/auth/v1/admin/users/")) return Response.json({id:url.pathname.split("/").pop(),role:"authenticated"});
    if (failed) return Response.json({message:"fixture unavailable"},{status:400});
    if (url.pathname.endsWith("iam_roles")) {
      const appRole = {id:"app-a:admin",name:"Admin",app_id:"app-a"};
      return Response.json(url.searchParams.get("id")?.startsWith("eq.") ? appRole : [appRole]);
    }
    if (url.pathname.endsWith("iam_user_roles")) return Response.json([{role_id:"admin",app_id:null}]);
    return Response.json([]);
  };
}
afterAll(() => { globalThis.fetch = original; });
test("global role assignment/update/deletion reject application definitions before mutation", async () => {
  fixture();
  await expect(PermissionService.assignUserRoles(env,"00000000-0000-4000-8000-000000000001",["app-a:admin"])).rejects.toThrow();
  await expect(PermissionService.createOrUpdateRole(env,{id:"app-a:admin",name:"Admin",permissions:["*:*"]})).rejects.toThrow();
  await expect(PermissionService.deleteRole(env,"app-a:admin")).rejects.toThrow();
  expect(writes).toBe(0);
});
test("global permission reads never revive static default roles when trusted resolution fails", async () => {
  fixture(); failed = true;
  await expect(PermissionService.listRoles(env)).rejects.toThrow("Trusted role resolution");
  await expect(PermissionService.getUserPermissions(env,"00000000-0000-4000-8000-000000000001")).rejects.toThrow("Trusted permission resolution");
  expect(writes).toBe(0);
});
