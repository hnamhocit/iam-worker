import { requireActiveIdentity, SecurityResolutionError } from "./identity";
import type { SupabaseClient } from "@supabase/supabase-js";
import { AUTH_CLIENT_FIELDS, assertClientSecurity } from "./clients";
import { verifyCredential } from "./credentials";
import { normalizeTokenRequest, OAuthProtocolError, redirectMatches, verifyS256 } from "./oauth";
import { issueRefreshToken, recordWorkerAuditLog } from "./refresh-tokens";

export async function exchangeAuthorizationCode(
  db: SupabaseClient,
  input: ReturnType<typeof normalizeTokenRequest>,
  issue: (userId: string, clientId: string) => Promise<{ accessToken: string; expiresIn: number }> | { accessToken: string; expiresIn: number },
) {
  async function verifyIdentity() {
    try { await requireActiveIdentity(db, record.user_id); }
    catch (error) {
      const unavailable = !(error instanceof SecurityResolutionError) || error.status === 503;
      throw new OAuthProtocolError(unavailable ? "temporarily_unavailable" : "invalid_grant",
        "Authorization identity unavailable", unavailable ? 503 : 400);
    }
  }
  const { data: app, error: appError } = await db.from("apps").select(AUTH_CLIENT_FIELDS).eq("id", input.clientId).maybeSingle<any>();
  if (appError) throw new OAuthProtocolError("temporarily_unavailable", "Client lookup unavailable", 503);
  if (!app || app.status !== "active" || !["public", "confidential"].includes(app.client_type)) throw new OAuthProtocolError("invalid_client", "Client is unavailable", 401);
  assertClientSecurity(app);
  if (!redirectMatches(app.redirect_uris, input.redirectUri, app.client_type))
    throw new OAuthProtocolError("invalid_grant", "Redirect URI is not registered");
  if (app.client_type === "confidential") {
    if (!await verifyCredential(input.secret, app.app_secret)) throw new OAuthProtocolError("invalid_client", "Valid client authentication required", 401);
  } else if (input.authentication !== "none") {
    throw new OAuthProtocolError("invalid_client", "Public clients must not use client authentication", 401);
  }
  const { data: record, error } = await db.from("oauth_codes")
    .select("client_id,user_id,redirect_uri,code_challenge,code_challenge_method,expires_at,used")
    .eq("code", input.code).eq("client_id", input.clientId).eq("redirect_uri", input.redirectUri)
    .eq("used", false).gt("expires_at", new Date().toISOString()).maybeSingle<any>();
  if (error) throw new OAuthProtocolError("temporarily_unavailable", "Authorization code lookup unavailable", 503);
  if (!record || record.used !== false || record.client_id !== input.clientId || record.redirect_uri !== input.redirectUri ||
      !record.user_id || !Number.isFinite(Date.parse(record.expires_at)) || Date.parse(record.expires_at) <= Date.now() ||
      !await verifyS256(input.verifier, record.code_challenge, record.code_challenge_method))
    throw new OAuthProtocolError("invalid_grant", "Invalid, expired or unbound authorization code/PKCE");
  await verifyIdentity();
  // Database clock, row lock/recheck and unique code constraint arbitrate concurrent callers.
  const consumed = await db.rpc("consume_oauth_code_v1", {
    p_code: input.code, p_client_id: input.clientId, p_redirect_uri: input.redirectUri,
    p_user_id: record.user_id, p_challenge: record.code_challenge,
    p_client_type: app.client_type, p_credential_hash: app.app_secret,
  });
  if (consumed.error) throw new OAuthProtocolError("temporarily_unavailable", "Authorization code consumption unavailable", 503);
  if (!Array.isArray(consumed.data) || consumed.data.length !== 1 || consumed.data[0].user_id !== record.user_id)
    throw new OAuthProtocolError("invalid_grant", "Authorization code already consumed or no longer valid");
  await verifyIdentity();
  const signed = await issue(record.user_id, input.clientId);
  const refreshToken = await issueRefreshToken(db, {
    userId: record.user_id,
    clientId: input.clientId,
    scope: "openid profile email",
  });
  await recordWorkerAuditLog(db, {
    actorId: record.user_id,
    appId: input.clientId,
    action: "oauth.token.issued",
    targetType: "oauth_code",
    targetId: input.clientId,
  });
  return {
    access_token: signed.accessToken,
    ...(refreshToken ? { refresh_token: refreshToken } : {}),
    token_type: "Bearer" as const,
    expires_in: signed.expiresIn,
    scope: "openid profile email",
  };
}
