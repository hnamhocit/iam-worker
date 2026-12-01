export function configuredIssuer(raw: string | undefined): string {
  if (!raw || raw.trim() !== raw || /[\\\x00-\x20\x7f?#]/.test(raw)) throw new Error("Explicit issuer/site URL configuration is required");
  const issuer = raw.replace(/\/$/, "");
  const u = new URL(issuer);
  if (!/^https?:\/\//.test(issuer) || u.username || u.password || u.search || u.hash ||
      (u.protocol !== "https:" && !(u.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname))))
    throw new Error("Invalid configured issuer");
  return issuer;
}
export function assertAccessClaims(payload: any, issuer: string, expectedAudience?: string): void {
  const now = Math.floor(Date.now() / 1000);
  if (!payload || typeof payload !== "object" || payload.iss !== issuer ||
      typeof payload.sub !== "string" || !payload.sub.trim() ||
      typeof payload.aud !== "string" || !payload.aud.trim() ||
      payload.app_id !== payload.aud ||
      !Number.isSafeInteger(payload.iat) || payload.iat > now ||
      !Number.isSafeInteger(payload.exp) || payload.exp <= now || payload.exp <= payload.iat ||
      (payload.nbf !== undefined && (!Number.isSafeInteger(payload.nbf) || payload.nbf > now)) ||
      (expectedAudience !== undefined && payload.aud !== expectedAudience))
    throw new Error("Invalid access token claims or audience");
}
export function assertIssuance(userId: string, clientId: string, ttl: number): void {
  if (typeof userId !== "string" || !userId.trim() || typeof clientId !== "string" || !clientId.trim() ||
      !Number.isSafeInteger(ttl) || ttl <= 0 || ttl > 3600) throw new Error("Invalid access token issuance parameters");
}
