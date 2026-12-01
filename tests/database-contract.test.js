import { test, expect } from "bun:test";
import { exchangeAuthorizationCode } from "../src/security/exchange";
test("legacy non-OAuth apps cannot look up or consume authorization codes", async () => {
  let codes = 0, rpc = 0, minted = 0;
  const db = { from(table) {
    if (table !== "apps") codes++;
    const q = { select: () => q, eq: () => q, maybeSingle: async () => ({ data: {
      id: "legacy", client_type: null, status: "active", app_secret: "legacy-fixture", redirect_uris: ["https://client.test/cb"],
    }, error: null }) }; return q;
  }, rpc() { rpc++; } };
  try {
    await exchangeAuthorizationCode(db, { clientId: "legacy", code: "fixture", redirectUri: "https://client.test/cb", verifier: "a".repeat(43), authentication: "none" }, () => { minted++; });
    throw new Error("accepted legacy client");
  } catch (error) { expect(error.error).toBe("invalid_client"); }
  expect(codes).toBe(0); expect(rpc).toBe(0); expect(minted).toBe(0);
});
