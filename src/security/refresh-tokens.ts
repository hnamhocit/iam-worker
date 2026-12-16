import type { SupabaseClient } from "@supabase/supabase-js";
import { AUTH_CLIENT_FIELDS, assertClientSecurity } from "./clients";
import { verifyCredential } from "./credentials";
import { requireActiveIdentity, SecurityResolutionError } from "./identity";
import { OAuthProtocolError } from "./oauth";

const REFRESH_TOKEN_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days

export async function hashRefreshToken(token: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(token),
  );
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function generateRefreshToken(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  const b64 = btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
  return `vntez_rt_${b64}`;
}

export async function recordWorkerAuditLog(
  db: SupabaseClient,
  entry: {
    actorId?: string | null;
    appId?: string | null;
    action: string;
    targetType?: string | null;
    targetId?: string | null;
    changes?: Record<string, unknown>;
  },
): Promise<void> {
  try {
    await db.from("audit_logs").insert({
      actor_id: entry.actorId ?? null,
      app_id: entry.appId ?? null,
      action: entry.action,
      target_type: entry.targetType ?? null,
      target_id: entry.targetId ?? null,
      changes: entry.changes ?? {},
    });
  } catch {
    // Non-blocking audit write
  }
}

export async function issueRefreshToken(
  db: SupabaseClient,
  params: { userId: string; clientId: string; scope?: string },
): Promise<string | null> {
  const plaintext = generateRefreshToken();
  const tokenHash = await hashRefreshToken(plaintext);
  const expiresAt = new Date(Date.now() + REFRESH_TOKEN_TTL_MS).toISOString();

  const { error } = await db.from("oauth_refresh_tokens").insert({
    token_hash: tokenHash,
    client_id: params.clientId,
    user_id: params.userId,
    scope: params.scope || "openid profile email",
    expires_at: expiresAt,
    revoked: false,
  });

  if (error) return null;
  return plaintext;
}

export function normalizeRefreshRequest(
  body: Record<string, unknown>,
  authorization?: string | null,
) {
  if (body.grant_type !== "refresh_token") {
    throw new OAuthProtocolError("unsupported_grant_type", "Unsupported grant type");
  }
  let clientId = (body.client_id ?? body.app_id) as string | undefined;
  let secret = (body.client_secret ?? body.app_secret) as string | undefined;
  let authentication: "none" | "client_secret_post" | "client_secret_basic" =
    secret !== undefined ? "client_secret_post" : "none";

  if (authorization) {
    if (!/^Basic [A-Za-z0-9+/]+=*$/.test(authorization) || secret !== undefined) {
      throw new OAuthProtocolError("invalid_client", "Invalid client authentication", 401);
    }
    try {
      const decoded = atob(authorization.slice(6));
      const colon = decoded.indexOf(":");
      if (colon < 1) throw new Error();
      const decode = (s: string) => decodeURIComponent(s.replace(/\+/g, " "));
      const id = decode(decoded.slice(0, colon));
      if (clientId !== undefined && clientId !== id) throw new Error();
      clientId = id;
      secret = decode(decoded.slice(colon + 1));
      authentication = "client_secret_basic";
    } catch {
      throw new OAuthProtocolError("invalid_client", "Invalid client authentication", 401);
    }
  }

  if (!clientId || typeof body.refresh_token !== "string" || !body.refresh_token) {
    throw new OAuthProtocolError("invalid_request", "client_id and refresh_token are required");
  }

  return { clientId, secret, authentication, refreshToken: body.refresh_token };
}

export async function exchangeRefreshToken(
  db: SupabaseClient,
  input: ReturnType<typeof normalizeRefreshRequest>,
  issue: (
    userId: string,
    clientId: string,
  ) => Promise<{ accessToken: string; expiresIn: number }> | { accessToken: string; expiresIn: number },
) {
  const { data: app, error: appError } = await db
    .from("apps")
    .select(AUTH_CLIENT_FIELDS)
    .eq("id", input.clientId)
    .maybeSingle<any>();
  if (appError) {
    throw new OAuthProtocolError("temporarily_unavailable", "Client lookup unavailable", 503);
  }
  if (!app || app.status !== "active" || !["public", "confidential"].includes(app.client_type)) {
    throw new OAuthProtocolError("invalid_client", "Client is unavailable", 401);
  }
  assertClientSecurity(app);
  if (app.client_type === "confidential") {
    if (!(await verifyCredential(input.secret, app.app_secret))) {
      throw new OAuthProtocolError("invalid_client", "Valid client authentication required", 401);
    }
  } else if (input.authentication !== "none") {
    throw new OAuthProtocolError("invalid_client", "Public clients must not use client authentication", 401);
  }

  const tokenHash = await hashRefreshToken(input.refreshToken);
  const { data: record, error } = await db
    .from("oauth_refresh_tokens")
    .select("id, client_id, user_id, scope, expires_at, revoked")
    .eq("token_hash", tokenHash)
    .eq("client_id", input.clientId)
    .maybeSingle<any>();

  if (error) {
    throw new OAuthProtocolError("temporarily_unavailable", "Refresh token lookup unavailable", 503);
  }
  if (!record) {
    throw new OAuthProtocolError("invalid_grant", "Invalid refresh token");
  }

  // Reuse detection: revoke all active tokens for this user + client
  if (record.revoked) {
    await db
      .from("oauth_refresh_tokens")
      .update({ revoked: true })
      .eq("user_id", record.user_id)
      .eq("client_id", input.clientId)
      .eq("revoked", false);
    await recordWorkerAuditLog(db, {
      actorId: record.user_id,
      appId: input.clientId,
      action: "oauth.refresh_token.reuse_detected",
      targetType: "oauth_refresh_token",
      targetId: record.id,
    });
    throw new OAuthProtocolError("invalid_grant", "Refresh token reuse detected");
  }

  if (!Number.isFinite(Date.parse(record.expires_at)) || Date.parse(record.expires_at) <= Date.now()) {
    throw new OAuthProtocolError("invalid_grant", "Refresh token expired");
  }

  try {
    await requireActiveIdentity(db, record.user_id);
  } catch (err) {
    const unavailable = !(err instanceof SecurityResolutionError) || err.status === 503;
    throw new OAuthProtocolError(
      unavailable ? "temporarily_unavailable" : "invalid_grant",
      "Authorization identity unavailable",
      unavailable ? 503 : 400,
    );
  }

  // Atomic rotation: revoke previous token only if still unrevoked
  const { data: revokedRows, error: revokeErr } = await db
    .from("oauth_refresh_tokens")
    .update({ revoked: true })
    .eq("id", record.id)
    .eq("revoked", false)
    .select("id");

  if (revokeErr || !Array.isArray(revokedRows) || revokedRows.length !== 1) {
    throw new OAuthProtocolError("invalid_grant", "Refresh token already rotated");
  }

  const scope = record.scope || "openid profile email";
  const signed = await issue(record.user_id, input.clientId);
  const nextRefreshToken = await issueRefreshToken(db, {
    userId: record.user_id,
    clientId: input.clientId,
    scope,
  });

  await recordWorkerAuditLog(db, {
    actorId: record.user_id,
    appId: input.clientId,
    action: "oauth.token.refreshed",
    targetType: "oauth_refresh_token",
    targetId: record.id,
  });

  return {
    access_token: signed.accessToken,
    ...(nextRefreshToken ? { refresh_token: nextRefreshToken } : {}),
    token_type: "Bearer" as const,
    expires_in: signed.expiresIn,
    scope,
  };
}

export async function revokeRefreshToken(
  db: SupabaseClient,
  token: string,
  clientId?: string,
): Promise<void> {
  if (!token) return;
  const tokenHash = await hashRefreshToken(token);
  let query = db
    .from("oauth_refresh_tokens")
    .update({ revoked: true })
    .eq("token_hash", tokenHash);
  if (clientId) query = query.eq("client_id", clientId);
  const { data } = await query.select("id, user_id, client_id");
  const row = Array.isArray(data) ? data[0] : null;
  if (row) {
    await recordWorkerAuditLog(db, {
      actorId: row.user_id,
      appId: row.client_id,
      action: "oauth.refresh_token.revoked",
      targetType: "oauth_refresh_token",
      targetId: row.id,
    });
  }
}
