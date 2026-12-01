import { configuredIssuer, assertAccessClaims, assertIssuance } from "../security/claims";
import { SignJWT, jwtVerify, importPKCS8, importSPKI, exportJWK, importJWK, type KeyLike } from "jose";
import type { Bindings } from "../types/bindings";
import type { AccessTokenClaims } from "../types/oauth";

/**
 * Lấy Issuer URL chuẩn từ bindings
 */
export function getIssuerUrl(env: Bindings): string {
  return configuredIssuer(env.VNTEZ_JWT_ISSUER);
}

/**
 * Ký Access Token JWT (HS256 hoặc RS256) chuẩn Web Crypto
 */
export async function signAccessToken(
  env: Bindings,
  params: {
    userId: string;
    clientId: string;
    email?: string;
    name?: string;
    avatar?: string | null;
    expiresInSeconds?: number;
  },
): Promise<{ accessToken: string; expiresIn: number }> {
  const expiresIn = params.expiresInSeconds ?? 3600;
  const issuer = getIssuerUrl(env);
  assertIssuance(params.userId, params.clientId, expiresIn);

  const { signingKey: key, algorithm } = await signingConfiguration(env);
  if (!key) throw new Error("JWT private signing key required");

  const jwt = await new SignJWT({
    email: params.email,
    name: params.name,
    avatar: params.avatar,
    app_id: params.clientId,
  })
    .setProtectedHeader({ alg: algorithm, typ: "JWT" })
    .setIssuedAt()
    .setIssuer(issuer)
    .setSubject(params.userId)
    .setAudience(params.clientId)
    .setExpirationTime(`${expiresIn}s`)
    .sign(key);

  return { accessToken: jwt, expiresIn };
}

/**
 * Xác thực Access Token JWT
 */
export async function verifyAccessToken(
  env: Bindings,
  token: string,
  expectedAudience?: string,
): Promise<AccessTokenClaims> {
  const issuer = getIssuerUrl(env);

  const { verificationKey: key, algorithm } = await signingConfiguration(env);
  const algorithms = [algorithm];

  const { payload } = await jwtVerify(token, key, {
    issuer,
    algorithms,
    audience: expectedAudience,
    requiredClaims: ["iss", "aud", "sub", "iat", "exp", "app_id"],
  });

  assertAccessClaims(payload, issuer, expectedAudience);

  return {
    sub: payload.sub as string,
    aud: payload.aud as string,
    iss: payload.iss as string,
    iat: payload.iat as number,
    exp: payload.exp as number,
    email: payload.email as string | undefined,
    name: payload.name as string | undefined,
    avatar: payload.avatar as string | null | undefined,
    app_id: payload.app_id as string,
  };
}

/** RSA configuration is authoritative when either RSA variable is present. */
async function signingConfiguration(env: Bindings) {
  if (env.VNTEZ_JWT_PRIVATE_KEY || env.VNTEZ_JWT_PUBLIC_KEY) {
    const privateKey = env.VNTEZ_JWT_PRIVATE_KEY
      ? await importPKCS8(env.VNTEZ_JWT_PRIVATE_KEY, "RS256", { extractable: true }) : undefined;
    const publicKey = env.VNTEZ_JWT_PUBLIC_KEY
      ? await importSPKI(env.VNTEZ_JWT_PUBLIC_KEY, "RS256", { extractable: true }) : undefined;
    const privateJwk = privateKey ? await exportJWK(privateKey) : undefined;
    const publicJwk = publicKey ? await exportJWK(publicKey) : undefined;
    const jwk = publicJwk || privateJwk;
    if (!jwk?.n || !jwk.e || rsaBits(jwk.n) < 2048)
      throw new Error("JWT RSA key must be at least 2048 bits");
    if (privateJwk && publicJwk && (privateJwk.n !== publicJwk.n || privateJwk.e !== publicJwk.e))
      throw new Error("JWT signing and verification keys do not match");
    const verificationKey = publicKey || await importJWK({ kty: "RSA", n: jwk.n, e: jwk.e, alg: "RS256" }, "RS256");
    return { signingKey: privateKey, verificationKey, algorithm: "RS256" };
  }
  const secret = env.VNTEZ_JWT_SECRET;
  if (!secret || new TextEncoder().encode(secret).length < 32 || secret.includes("-----BEGIN"))
    throw new Error("Explicit JWT secret of at least 32 bytes required");
  const key = new TextEncoder().encode(secret);
  return { signingKey: key, verificationKey: key, algorithm: "HS256" };
}

function rsaBits(modulus: string): number {
  const bytes = atob(modulus.replace(/-/g, "+").replace(/_/g, "/"));
  return (bytes.length - 1) * 8 + (32 - Math.clz32(bytes.charCodeAt(0)));
}
