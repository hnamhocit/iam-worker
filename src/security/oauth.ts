/** Shared contract, mirrored between the two independently deployed runtimes. */
export class OAuthProtocolError extends Error {
  constructor(public error: string, message: string, public status: 400 | 401 | 503 = 400) { super(message); }
}
const controls = /[\s\\\x00-\x1f\x7f]/;
export function validRedirectUri(raw: unknown, clientType: "public" | "confidential" = "public"): raw is string {
  if (typeof raw !== "string" || !raw || controls.test(raw) || /[%](?:0[0-9a-f]|1[0-9a-f]|7f|5c|2a)/i.test(raw) || raw.includes("*") || raw.includes("#")) return false;
  try {
    const u = new URL(raw);
    if (u.username || u.password) return false;
    if (u.protocol === "https:") return /^https:\/\/[^/]/.test(raw) && !!u.hostname;
    if (u.protocol === "http:") return /^http:\/\/[^/]/.test(raw) && ["127.0.0.1", "[::1]", "localhost"].includes(u.hostname);
    // Reverse-domain private-use schemes; retain the existing reviewed VNTEZ native scheme.
    return clientType === "public" && (/^[a-z][a-z0-9+-]*(?:\.[a-z0-9+-]+)+:$/.test(u.protocol) || u.protocol === "vntez-bman:") && u.pathname.startsWith("/");
  } catch { return false; }
}
export function redirectMatches(registered: string[], requested: unknown, clientType: "public" | "confidential" = "public"): requested is string {
  return validRedirectUri(requested, clientType) && registered.some(uri => uri === requested && validRedirectUri(uri, clientType));
}
export function assertAuthorizationPkce(challenge: unknown, method: unknown): asserts challenge is string {
  if (method !== "S256" || typeof challenge !== "string" || !/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(challenge))
    throw new OAuthProtocolError("invalid_request", "A valid S256 PKCE challenge and method are required");
}
export async function verifyS256(verifier: unknown, challenge: unknown, method: unknown): Promise<boolean> {
  if (typeof verifier !== "string" || !/^[A-Za-z0-9._~-]{43,128}$/.test(verifier)) return false;
  try { assertAuthorizationPkce(challenge, method); } catch { return false; }
  const bytes = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
  const computed = btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  return computed === challenge;
}
function alias(body: Record<string, unknown>, primary: string, legacy: string): string | undefined {
  const a = body[primary], b = body[legacy];
  if ((a !== undefined && typeof a !== "string") || (b !== undefined && typeof b !== "string") || (a !== undefined && b !== undefined && a !== b))
    throw new OAuthProtocolError("invalid_request", "Conflicting or malformed client parameters");
  return (a ?? b) as string | undefined;
}
export function normalizeTokenRequest(body: Record<string, unknown>, authorization?: string | null) {
  if (body.grant_type !== "authorization_code") throw new OAuthProtocolError("unsupported_grant_type", "Only authorization_code is supported");
  let clientId = alias(body, "client_id", "app_id");
  let secret = alias(body, "client_secret", "app_secret");
  let authentication = secret !== undefined ? "client_secret_post" : "none";
  if (authorization) {
    if (!/^Basic [A-Za-z0-9+/]+=*$/.test(authorization) || secret !== undefined)
      throw new OAuthProtocolError("invalid_client", "Unsupported or conflicting client authentication", 401);
    try {
      const decoded = atob(authorization.slice(6));
      const colon = decoded.indexOf(":");
      if (colon < 1) throw new Error();
      const decode = (s: string) => decodeURIComponent(s.replace(/\+/g, " "));
      const id = decode(decoded.slice(0, colon));
      if (clientId !== undefined && clientId !== id) throw new Error();
      clientId = id; secret = decode(decoded.slice(colon + 1)); authentication = "client_secret_basic";
    } catch { throw new OAuthProtocolError("invalid_client", "Invalid client authentication", 401); }
  }
  if (!clientId || typeof body.code !== "string" || !body.code || typeof body.redirect_uri !== "string" ||
      typeof body.code_verifier !== "string" || !/^[A-Za-z0-9._~-]{43,128}$/.test(body.code_verifier))
    throw new OAuthProtocolError("invalid_request", "Client, code, redirect URI and valid PKCE verifier are required");
  return { clientId, secret, authentication, code: body.code, redirectUri: body.redirect_uri, verifier: body.code_verifier };
}

export async function readTokenBody(request: Request): Promise<Record<string, unknown>> {
  const type = request.headers.get("content-type") || "";
  if (type.includes("application/x-www-form-urlencoded")) {
    const body: Record<string, unknown> = Object.create(null);
    for (const [key, value] of new URLSearchParams(await request.text())) {
      if (Object.hasOwn(body, key)) throw new OAuthProtocolError("invalid_request", "Duplicate token parameters");
      body[key] = value;
    }
    return body;
  }
  if (!type.includes("application/json")) throw new OAuthProtocolError("invalid_request", "Use form-urlencoded or JSON");
  let body: unknown;
  try { body = await request.json(); } catch { throw new OAuthProtocolError("invalid_request", "Invalid JSON token request"); }
  if (!body || typeof body !== "object" || Array.isArray(body)) throw new OAuthProtocolError("invalid_request", "Invalid token request");
  return body as Record<string, unknown>;
}
