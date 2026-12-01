import { test, expect } from "bun:test";
import { randomBytes, createHmac, generateKeyPairSync } from "node:crypto";
import { verifyAccessToken } from "../src/utils/jwt";
const signingSecret = randomBytes(48).toString("hex");
const env = { NEXT_PUBLIC_SITE_URL: "https://issuer.test", VNTEZ_JWT_ISSUER: "https://issuer.test", VNTEZ_JWT_SECRET: signingSecret };
const key = new TextEncoder().encode(signingSecret);
const now = Math.floor(Date.now()/1000);
const base = { iss: env.NEXT_PUBLIC_SITE_URL, sub: "user", aud: "app-a", app_id: "app-a", iat: now, exp: now+3600 };
async function forge(patch = {}, algorithm = "HS256", signingKey = key) {
  const payload = { ...base, ...patch };
  for (const field of Object.keys(payload)) if (payload[field] === undefined) delete payload[field];
  const header = Buffer.from(JSON.stringify({ alg: algorithm, typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const signature = createHmac(algorithm === "HS384" ? "sha384" : "sha256", signingKey).update(`${header}.${body}`).digest("base64url");
  return `${header}.${body}.${signature}`;
}
const verify = async (token,aud) => verifyAccessToken(env,token,aud);

test("JWT contract validates legitimate tokens and exact expected application", async () => {
  const token = await forge();
  expect((await verify(token,"app-a")).aud).toBe("app-a");
  await expect(verify(token,"app-b")).rejects.toThrow();
});
test("JWT rejects signature, algorithm, issuer, audience, subject, expiration and not-before failures", async () => {
  const invalidClaims = [
    { iss: "https://wrong-issuer.test" }, { iss: "https://issuer.test/" }, { iss: undefined }, { aud: undefined },
    { aud: ["app-a", "app-b"] }, { aud: "app-b" }, { app_id: "app-b" }, { app_id: undefined },
    { sub: undefined }, { sub: 123 }, { aud: "" }, { sub: "" }, { exp: undefined }, { exp: now-1 },
    { exp: "later" }, { exp: now+10.5 }, { exp: now-100, iat: now-200 }, { iat: undefined }, { iat: now+100 }, { nbf: now+100 }, { nbf: "invalid" },
  ];
  for (const claims of invalidClaims) {
    const token = await forge(claims);
    await expect(verify(token,"app-a")).rejects.toThrow();
  }
  await expect(verify(await forge({},"HS256",new TextEncoder().encode(randomBytes(48).toString("hex"))),"app-a")).rejects.toThrow();
  await expect(verify(await forge({},"HS384"),"app-a")).rejects.toThrow();
  const unsigned = btoa(JSON.stringify({ alg:"none" })) + "." + btoa(JSON.stringify(base)) + ".";
  await expect(verify(unsigned,"app-a")).rejects.toThrow();
});

test("RSA verifier never accepts an HMAC token signed with public-key bytes", async () => {
  const { publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048, publicKeyEncoding: { type: "spki", format: "pem" } });
  const token = await forge({},"HS256",new TextEncoder().encode(publicKey));
  const attempt = async () => await verifyAccessToken({ ...env, VNTEZ_JWT_PUBLIC_KEY: publicKey },token,"app-a");
  await expect(attempt()).rejects.toThrow();
});
