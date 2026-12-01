import { test, expect } from "bun:test";
import { createHash, randomBytes } from "node:crypto";
import { exchangeAuthorizationCode } from "../src/security/exchange";
import { normalizeTokenRequest, validRedirectUri, redirectMatches, assertAuthorizationPkce } from "../src/security/oauth";
import { safeNavigationTarget } from "../src/security/navigation";
import { hashClientSecret } from "../src/security/credentials";

async function fixture(type = "confidential") {
  const secret = randomBytes(24).toString("hex"), verifier = randomBytes(32).toString("hex");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const app = { id: "app-a", name: "Test", client_type: type, app_secret: type === "public" ? null : await hashClientSecret(secret), status: "active", is_internal: false, redirect_uris: ["https://client.test/callback?tenant=a"] };
  const record = { code: randomBytes(32).toString("hex"), client_id: app.id, user_id: "user", used: false, redirect_uri: app.redirect_uris[0], code_challenge: challenge, code_challenge_method: "S256", expires_at: new Date(Date.now() + 60000).toISOString() };
  let minted = 0, rpcCalls = 0, dbFailure = false;
  let identity = { id: record.user_id, role: "authenticated" }, identityFailure = false, identityReads = 0, revokeAfterConsume = false;
  const db = {
    auth: { admin: { getUserById: async () => {
      identityReads++;
      return { data: { user: revokeAfterConsume && record.used ? null : identity }, error: identityFailure ? { status: 503 } : null };
    } } },
    from(table) {
      const filters = [];
      const row = table === "apps" ? app : record;
      const q = { select: () => q, eq: (key,value) => { filters.push([key,value]); return q; }, gt: () => q,
        maybeSingle: async () => ({ data: filters.every(([key,value]) => row[key] === value) ? { ...row } : null, error: null }) }; return q;
    },
    async rpc(name, args) {
      expect(name).toBe("consume_oauth_code_v1");
      expect(Object.keys(args).sort()).toEqual(["p_code", "p_client_id", "p_redirect_uri", "p_user_id", "p_challenge", "p_client_type", "p_credential_hash"].sort());
      expect(args.p_user_id).toBe(record.user_id);
      expect(args.p_client_type).toBe(app.client_type);
      expect(args.p_credential_hash).toBe(app.app_secret);
      rpcCalls++;
      if (dbFailure) return { error: { message: "fixture failure" }, data: null };
      if (record.used || args.p_code !== record.code || args.p_client_id !== record.client_id || args.p_redirect_uri !== record.redirect_uri || args.p_challenge !== record.code_challenge) return { data: [], error: null };
      record.used = true; return { data: [{ user_id: record.user_id }], error: null };
    },
  };
  const body = { grant_type: "authorization_code", client_id: app.id, code: record.code, redirect_uri: record.redirect_uri, code_verifier: verifier, ...(type === "confidential" ? { client_secret: secret } : {}) };
  const issue = () => { minted++; return { accessToken: "synthetic-response", expiresIn: 3600 }; };
  return { app, record, body, db, issue, exchange: async body => exchangeAuthorizationCode(db, normalizeTokenRequest(body), issue), minted: () => minted, rpcCalls: () => rpcCalls, failDb: () => { dbFailure = true; }, revoke: () => { identity = null; }, failIdentity: () => { identityFailure = true; }, revokeDuringConsume: () => { revokeAfterConsume = true; } };
}

test("mocked atomic RPC: valid exchange, replay rejection and exactly one concurrent token response", async () => {
  const f = await fixture();
  const results = await Promise.allSettled(Array.from({ length: 16 }, () => f.exchange(f.body)));
  expect(results.filter(r => r.status === "fulfilled").length).toBe(1);
  expect(f.minted()).toBe(1);
  await expect(f.exchange(f.body)).rejects.toThrow();
});
test("all binding/PKCE/auth checks fail before consuming code", async () => {
  const modifications = [
    { client_secret: undefined }, { client_secret: "wrong" }, { code_verifier: undefined },
    { code_verifier: "short" }, { code_verifier: "a".repeat(43) },
    { client_id: "app-b" }, { code: "unknown-fixture-code" }, { client_type: "public", client_secret: undefined }, { redirect_uri: "https://client.test/callback?tenant=b" },
    { app_id: "conflicting-alias" },
  ];
  for (const patch of modifications) {
    const f = await fixture();
    await expect(f.exchange({ ...f.body, ...patch })).rejects.toThrow();
    expect(f.minted()).toBe(0); expect(f.rpcCalls()).toBe(0);
  }
  for (const patch of [{ expires_at: new Date(Date.now()-1000).toISOString() }, { code_challenge: null }, { code_challenge_method: "plain" }, { code_challenge_method: null }]) {
    const f = await fixture(); Object.assign(f.record, patch);
    await expect(f.exchange(f.body)).rejects.toThrow(); expect(f.rpcCalls()).toBe(0);
  }
});
test("public PKCE works without secret; supplied auth and database failure cannot mint tokens", async () => {
  const f = await fixture("public"); await f.exchange(f.body); expect(f.minted()).toBe(1);
  const g = await fixture("public");
  await expect(g.exchange({ ...g.body, client_secret: g.app.id })).rejects.toThrow(); expect(g.rpcCalls()).toBe(0);
  const h = await fixture(); h.failDb();
  await expect(h.exchange(h.body)).rejects.toThrow(); expect(h.minted()).toBe(0);
});
test("Basic authentication is explicit, alias conflicts and mixed methods rejected", async () => {
  const f = await fixture();
  const { client_secret, ...body } = f.body;
  const basic = `Basic ${btoa(encodeURIComponent(body.client_id) + ":" + encodeURIComponent(client_secret))}`;
  await exchangeAuthorizationCode(f.db, normalizeTokenRequest(body, basic), f.issue);
  expect(f.minted()).toBe(1);
  expect(() => normalizeTokenRequest(f.body, basic)).toThrow();
  expect(() => normalizeTokenRequest({ ...body, client_id: "other" }, basic)).toThrow();
  expect(() => normalizeTokenRequest(body, "Bearer unsupported")).toThrow();
});
test("strict S256 authorization and exact safe URI policy", () => {
  const challenge = createHash("sha256").update("v".repeat(43)).digest("base64url");
  assertAuthorizationPkce(challenge, "S256");
  for (const [c, m] of [[undefined,"S256"], [challenge,undefined], [challenge,"plain"], ["invalid","S256"]]) expect(() => assertAuthorizationPkce(c,m)).toThrow();
  const registered = ["https://client.test/cb?tenant=a"];
  expect(redirectMatches(registered, registered[0])).toBe(true);
  for (const uri of ["https://client.test/cb?tenant=b", "https://client.test/cb", "https://client.test/cb/extra", "https://client.test/cb?tenant=a#fragment"]) expect(redirectMatches(registered, uri)).toBe(false);
  for (const uri of ["javascript:alert(1)", "data:text/html,x", "http://remote.test/cb", "https://*.test/cb", "https://client.test/cb#", "https://user:pass@client.test/cb", "https://client.test/\\evil", "https://client.test/%0acb"]) expect(validRedirectUri(uri)).toBe(false);
  for (const uri of ["http://127.0.0.1:5173/cb", "http://[::1]:5173/cb", "http://localhost:3000/cb", "com.vntez.native:/callback", "vntez-bman://auth/callback"]) expect(validRedirectUri(uri)).toBe(true);
  expect(validRedirectUri("com.vntez.native:/callback", "confidential")).toBe(false);
  expect(redirectMatches(["http://127.0.0.1:5173/cb"], "http://127.0.0.1:9999/cb")).toBe(false);
});
test("return URL policy rejects arbitrary hosts, suffix tricks and encoded scheme-relative targets", () => {
  const issuer = "https://issuer.test";
  for (const value of ["https://evil.test/path", "https://attacker.vercel.app/", "https://vntez.com.evil.test/", "//evil.test/", "/%2fevil.test", "/%255cevil.test", "/.//evil.test", "/%2e//evil.test", " https://evil.test/", "javascript:alert(1)"]) expect(safeNavigationTarget(value,issuer)).toBeNull();
  expect(safeNavigationTarget("/oauth/authorize?scope=openid%20profile&redirect_uri=https%3A%2F%2Fpartner.test%2Fcb",issuer)).toBe("/oauth/authorize?scope=openid%20profile&redirect_uri=https%3A%2F%2Fpartner.test%2Fcb");
  expect(safeNavigationTarget("/oauth/authorize?client_id=a",issuer)).toBe("/oauth/authorize?client_id=a");
  expect(safeNavigationTarget("https://partner.test/done",issuer,JSON.stringify(["https://partner.test/done"]))).toBe("https://partner.test/done");
  expect(safeNavigationTarget("https://partner.test/done?next=evil",issuer,JSON.stringify(["https://partner.test/done"]))).toBeNull();
});

test("revoked identities and Auth outages cannot exchange codes or mint tokens", async () => {
  for (const mode of ["revoke", "failIdentity", "revokeDuringConsume"]) {
    const f = await fixture(); f[mode]();
    await expect(f.exchange(f.body)).rejects.toThrow();
    expect(f.minted()).toBe(0);
    expect(f.rpcCalls()).toBe(mode === "revokeDuringConsume" ? 1 : 0);
  }
});
