import { test, expect, afterAll } from "bun:test";
import { generateKeyPairSync, randomBytes, createHash } from "node:crypto";
import app from "../src/index";
import { signAccessToken, verifyAccessToken } from "../src/utils/jwt";
import { hashClientSecret } from "../src/security/credentials";

const originalFetch = globalThis.fetch;
afterAll(() => { globalThis.fetch = originalFetch; });
const env = { NEXT_PUBLIC_SUPABASE_URL: "https://supabase.test", SUPABASE_SERVICE_ROLE_KEY: "synthetic-service-key", NEXT_PUBLIC_SITE_URL: "https://issuer.test", VNTEZ_JWT_ISSUER: "https://issuer.test", NEXT_PUBLIC_WEB_URL: "https://web.test", VNTEZ_JWT_SECRET: randomBytes(32).toString("hex") };
let user = { id: "00000000-0000-4000-8000-000000000002", role: "authenticated" }, membership = [], failLookup = false, schemaError = false, appWrites = 0;
let storedApp, storedCode;
const globalRoles = new Map([["admin", {id:"admin",name:"Admin",app_id:null}], ["member",{id:"member",name:"Member",app_id:null}]]);
const json = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json" } });
globalThis.fetch = async (input, init = {}) => {
  const url = new URL(typeof input === "string" ? input : input.url || input.toString());
  if (url.hostname !== "supabase.test") throw new Error("Network outside test fixture blocked");
  const headers = new Headers(init.headers || (input instanceof Request ? input.headers : undefined));
  if (url.pathname === "/auth/v1/user") {
    return headers.get("Authorization") === "Bearer synthetic-valid-user" ? json(user) : json({ message: "invalid or expired" }, 401);
  }
  if (url.pathname.startsWith("/auth/v1/admin/users/")) return json({ id: decodeURIComponent(url.pathname.split("/").pop()), role: "authenticated" });
  const method = init.method || "GET";
  if (url.pathname.endsWith("/iam_user_roles")) {
    if (method === "GET") {
      const scope = url.searchParams.get("app_id");
      return failLookup ? json({ message: "lookup unavailable" }, 400) : json(scope ? membership.filter(r => scope === "is.null" ? r.app_id === null : r.app_id === scope.slice(3)) : membership);
    }
    return json(null);
  }
  if (url.pathname.endsWith("/apps")) {
    if (method === "POST") {
      appWrites++;
      if (schemaError) return json({ message: "Could not find the 'app_secret' column of 'apps'" }, 400);
      storedApp = JSON.parse(init.body)[0];
      return json(storedApp);
    }
    if (method === "DELETE") return json(null);
    return json(url.searchParams.has("id") ? storedApp : [storedApp]);
  }
  if (url.pathname.endsWith("/rpc/consume_oauth_code_v1")) {
    const args = JSON.parse(init.body);
    if (storedCode.used || storedCode.client_id !== args.p_client_id || storedCode.redirect_uri !== args.p_redirect_uri || storedCode.code_challenge !== args.p_challenge) return json([]);
    storedCode.used = true; return json([{ user_id: storedCode.user_id }]);
  }
  if (url.pathname.endsWith("/oauth_codes")) return json(method === "PATCH" ? null : storedCode);
  if (url.pathname.endsWith("/iam_roles")) {
    if (method === "POST") { const record = JSON.parse(init.body); globalRoles.set(record.id,record); return json(null); }
    if (method === "DELETE") return json(null);
    const roles = [...globalRoles.values()];
    const id = url.searchParams.get("id");
    if (id?.startsWith("eq.")) return json(globalRoles.get(id.slice(3)) || null);
    if (id?.startsWith("in.")) return json(roles.filter(r=>id.includes(r.id)));
    return json(roles);
  }
  if (url.pathname.endsWith("/iam_role_permissions")) return json([]);
  throw new Error("Unhandled test fixture request");
};
const request = (path, method = "GET", token, body) => app.request(path, { method, headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}), "Content-Type": "application/json" }, ...(body ? { body: JSON.stringify(body) } : {}) }, env);

test("all administrative namespaces reject anonymous, invalid, expired, wrong-scope and non-global callers", async () => {
  const routes = [["/api/clients", "GET"], ["/api/apps", "GET"], ["/api/clients/example", "GET"], ["/api/iam/roles", "GET"], ["/api/iam/users/victim/permissions", "GET"], ["/api/apps", "POST"], ["/api/clients/example", "DELETE"], ["/api/clients/example", "PATCH"], ["/api/iam/roles", "POST"], ["/api/iam/roles/example", "DELETE"], ["/api/iam/users/victim/roles", "POST"], ["/api/iam/evaluate", "POST"], ["/api/iam/matrix", "GET"]];
  const forged = { userId: "admin", role: "admin", email: "admin@example.test", is_internal: true };
  for (const [path, method] of routes) {
    for (const credential of [undefined, "invalid", "expired", "wrong-app-token"]) expect((await request(path, method, credential, method === "GET" ? undefined : forged)).status).toBe(401);
    membership = [];
    expect((await request(path, method, "synthetic-valid-user", method === "GET" ? undefined : forged)).status).toBe(403);
    membership = [{ role_id: "admin", app_id: "app-specific" }];
    expect((await request(path, method, "synthetic-valid-user", method === "GET" ? undefined : forged)).status).toBe(403);
  }
  failLookup = true;
  expect((await request("/api/clients", "GET", "synthetic-valid-user")).status).toBe(503);
  failLookup = false;
});

test("global admin registration, sanitized list/detail, role assignment and schema failure", async () => {
  membership = [{ role_id: "admin", app_id: null }];
  const registration = await request("/api/clients", "POST", "synthetic-valid-user", { name: "Test client", redirect_uris: ["https://client.test/cb"], is_confidential: true, is_internal: true });
  expect(registration.status).toBe(201);
  const result = await registration.json();
  expect(typeof result.generatedSecret).toBe("string");
  expect(result.data.is_internal).toBe(true);
  expect(result.data.app_secret).toBeUndefined();
  for (const path of ["/api/clients", `/api/clients/${storedApp.id}`]) {
    const response = await request(path, "GET", "synthetic-valid-user");
    expect(response.status).toBe(200);
    expect(JSON.stringify(await response.json()).includes(storedApp.app_secret)).toBe(false);
  }
  expect((await request("/api/iam/users/00000000-0000-4000-8000-000000000001/roles", "POST", "synthetic-valid-user", { roleIds: ["member"] })).status).toBe(200);
  expect((await request("/api/iam/roles", "POST", "synthetic-valid-user", { id: "test-role", name: "Test role", permissions: ["files:read:self"] })).status).toBe(201);
  expect((await request("/api/iam/roles/test-role", "DELETE", "synthetic-valid-user")).status).toBe(200);
  expect((await request(`/api/clients/${storedApp.id}`, "DELETE", "synthetic-valid-user")).status).toBe(200);
  schemaError = true; appWrites = 0;
  expect((await request("/api/clients", "POST", "synthetic-valid-user", { name: "Schema test", redirect_uris: ["https://client.test/cb"], is_confidential: true })).status).toBe(503);
  expect(appWrites).toBe(1); schemaError = false;
});

test("public OAuth discovery, authorize and valid token exchange remain accessible", async () => {
  expect((await request("/.well-known/openid-configuration")).status).toBe(200);
  expect((await request("/oauth/authorize")).status).toBe(302);
  const secret = randomBytes(24).toString("hex");
  storedApp = { id: "test-client", client_type: "confidential", app_secret: await hashClientSecret(secret), status: "active", is_internal: false, redirect_uris: ["https://client.test/cb"] };
  storedCode = { code: "synthetic-code", client_id: storedApp.id, user_id: "00000000-0000-4000-8000-000000000001", redirect_uri: storedApp.redirect_uris[0], code_challenge: null, used: false, expires_at: new Date(Date.now() + 60000).toISOString() };
  const firstVerifier = randomBytes(32).toString("hex");
  storedCode.code_challenge = createHash("sha256").update(firstVerifier).digest("base64url");
  storedCode.code_challenge_method = "S256";
  const body = { code_verifier: firstVerifier, grant_type: "authorization_code", client_id: storedApp.id, code: storedCode.code, redirect_uri: storedCode.redirect_uri, client_secret: storedApp.app_secret };
  expect((await request("/oauth/token", "POST", undefined, body)).status).toBe(401);
  const response = await request("/oauth/token", "POST", undefined, { ...body, client_secret: secret });
  expect(response.status).toBe(200);
  expect((await request("/oauth/token", "POST", undefined, { ...body, client_secret: secret })).status).toBe(400);
  const token = await response.json();
  expect((await verifyAccessToken(env, token.access_token)).sub).toBe("00000000-0000-4000-8000-000000000001");
  const verifier = randomBytes(32).toString("hex");
  storedApp = { ...storedApp, client_type: "public", app_secret: null };
  storedCode = { ...storedCode, used: false, code_challenge: createHash("sha256").update(verifier).digest("base64url"), code_challenge_method: "S256" };
  expect((await request("/oauth/token", "POST", undefined, { ...body, client_secret: undefined, code_verifier: verifier })).status).toBe(200);
});

test("JWT requires explicit valid configuration, preserves HS256/RS256 and rejects mismatch", async () => {
  const params = { userId: "user", clientId: "client" };
  const validToken = (await signAccessToken(env, params)).accessToken;
  for (const invalid of [{}, { VNTEZ_JWT_SECRET: "short" }, { VNTEZ_JWT_PRIVATE_KEY: "malformed", VNTEZ_JWT_SECRET: env.VNTEZ_JWT_SECRET }]) {
    const config = { NEXT_PUBLIC_SITE_URL: env.NEXT_PUBLIC_SITE_URL, VNTEZ_JWT_ISSUER: env.VNTEZ_JWT_ISSUER, ...invalid };
    await expect(signAccessToken(config, params)).rejects.toThrow();
    await expect(verifyAccessToken(config, validToken)).rejects.toThrow();
  }
  const pair = generateKeyPairSync("rsa", { modulusLength: 2048, privateKeyEncoding: { type: "pkcs8", format: "pem" }, publicKeyEncoding: { type: "spki", format: "pem" } });
  const config = { ...env, VNTEZ_JWT_PRIVATE_KEY: pair.privateKey, VNTEZ_JWT_PUBLIC_KEY: pair.publicKey };
  const { accessToken } = await signAccessToken(config, params);
  expect((await verifyAccessToken(config, accessToken)).sub).toBe("user");
  expect((await verifyAccessToken({ ...config, VNTEZ_JWT_PUBLIC_KEY: undefined }, accessToken)).sub).toBe("user");
  await expect(signAccessToken({ ...config, VNTEZ_JWT_PUBLIC_KEY: generateKeyPairSync("rsa", { modulusLength: 2048, publicKeyEncoding: { type: "spki", format: "pem" } }).publicKey }, params)).rejects.toThrow();
});

test("Worker logout drops untrusted returns; UserInfo rejects cross-application audience", async () => {
  const response = await request("/oauth/logout?redirect_url=https%3A%2F%2Fevil.test%2F");
  expect(new URL(response.headers.get("Location")).origin).toBe("https://web.test");
  expect(new URL(response.headers.get("Location")).searchParams.has("redirect_url")).toBe(false);
  const { accessToken } = await signAccessToken(env, { userId: "user", clientId: "app-a" });
  expect((await app.request("/oauth/userinfo?app_id=app-b", { headers: { Authorization: `Bearer ${accessToken}` } }, env)).status).toBe(401);
});

test("Worker registration rejects unsafe redirects before inserting client records", async () => {
  membership = [{ role_id: "admin", app_id: null }];
  const before = appWrites;
  for (const uri of ["javascript:alert(1)", "http://remote.test/cb", "https://*.test/cb", "https://client.test/cb#fragment", "com.vntez.native:/callback"]) {
    const response = await request("/api/clients", "POST", "synthetic-valid-user", { name: "Invalid redirect fixture", redirect_uris: [uri], is_confidential: true });
    expect(response.status).toBe(400);
  }
  expect(appWrites).toBe(before);
});
