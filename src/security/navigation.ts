import { configuredIssuer } from "./claims";
import { validRedirectUri } from "./oauth";
const trustedHomes = ["https://vntez.vercel.app/", "https://vntez-console.vercel.app/", "https://vntez-id.vercel.app/", "https://vntez-iam.vercel.app/"];
export function navigationOrigin(issuer: string | undefined): string {
  return new URL(configuredIssuer(issuer)).origin;
}
export function safeNavigationTarget(raw: unknown, issuer: string | undefined, allowedJson?: string): string | null {
  if (typeof raw !== "string" || !raw || raw.trim() !== raw) return null;
  try {
    const origin = navigationOrigin(issuer);
    if (/[\\\x00-\x20\x7f]/.test(raw)) return null;
    // Decode only the path. Encoded OAuth query values (scope/redirect_uri/state) remain opaque.
    let decoded = raw.split(/[?#]/, 1)[0];
    for (let i = 0; i < 3; i++) {
      if (/[\\\x00-\x20\x7f]/.test(decoded) || decoded.startsWith("//")) return null;
      const next = decodeURIComponent(decoded);
      if (next === decoded) break;
      decoded = next;
    }
    const target = new URL(raw, origin);
    if (raw.startsWith("/")) return target.origin === origin && !target.pathname.startsWith("//") ? raw : null;
    if (!validRedirectUri(raw, "confidential")) return null;
    if (target.origin === origin) return target.href;
    const extra: unknown = allowedJson ? JSON.parse(allowedJson) : [];
    if (!Array.isArray(extra) || !extra.every(u => typeof u === "string" && validRedirectUri(u, "confidential"))) return null;
    return [...trustedHomes, ...extra].some(u => new URL(u).href === target.href) ? target.href : null;
  } catch { return null; }
}
