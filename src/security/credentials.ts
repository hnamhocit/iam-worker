/** Only explicitly versioned hashes are accepted. Legacy records require operator migration. */
export async function hashClientSecret(secret: string): Promise<string> {
  const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(secret));
  return "sha256:v1:" + Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2, "0")).join("");
}

export async function verifyCredential(secret?: string, stored?: string | null): Promise<boolean> {
  if (typeof secret !== "string" || typeof stored !== "string" || !/^sha256:v1:[0-9a-f]{64}$/.test(stored)) return false;
  const actual = await hashClientSecret(secret);
  // Use the platform's native HMAC verification for timing-safe digest comparison.
  // The ephemeral key is comparison-only and never stored or used as credential material.
  const key = await crypto.subtle.generateKey({ name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
  if ("privateKey" in key) throw new Error("Unexpected comparison key type");
  const expected = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(stored));
  return crypto.subtle.verify("HMAC", key, expected, new TextEncoder().encode(actual));
}
