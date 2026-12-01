import { test, expect } from "bun:test";
import app from "../src/index";
test("UserInfo preflight permits the legacy audience header for browser SDK consumers", async () => {
  const response = await app.request("https://issuer.test/oauth/userinfo", {
    method: "OPTIONS", headers: { Origin: "https://consumer.test",
      "Access-Control-Request-Method": "GET", "Access-Control-Request-Headers": "authorization,x-app-id" },
  }, {});
  expect(response.status).toBe(204);
  expect(response.headers.get("Access-Control-Allow-Origin")).toBe("https://consumer.test");
  expect(response.headers.get("Access-Control-Allow-Headers").toLowerCase()).toContain("x-app-id");
});
