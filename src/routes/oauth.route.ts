import { safeNavigationTarget } from "../security/navigation";
import { normalizeTokenRequest, OAuthProtocolError, readTokenBody } from "../security/oauth";
import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
import type { AppEnv } from "../types/bindings";
import { OAuthService } from "../services/oauth.service";

export const oauthRoutes = new Hono<AppEnv>();

/**
 * GET /oauth/authorize: Chuyển hướng trình duyệt tới giao diện xác thực và chấp thuận
 */
oauthRoutes.get("/authorize", (c) => {
  const webUrl = c.env.NEXT_PUBLIC_WEB_URL || "https://vntez-iam.vercel.app";
  const incomingUrl = new URL(c.req.url);
  const targetUrl = new URL("/oauth/authorize", webUrl);
  targetUrl.search = incomingUrl.search;
  return c.redirect(targetUrl.toString(), 302);
});

/**
 * POST /oauth/token: Trao đổi Authorization Code lấy Access Token (PKCE + Secret)
 * Hỗ trợ cả application/x-www-form-urlencoded (RFC chuẩn) và application/json
 */
oauthRoutes.post("/token", async (c) => {
  c.header("Cache-Control", "no-store");
  c.header("Pragma", "no-cache");
  try {
    const rawBody = await readTokenBody(c.req.raw);
    const tokenResult =
      rawBody.grant_type === "refresh_token"
        ? await OAuthService.refreshToken(c.env, rawBody, c.req.header("Authorization"))
        : await OAuthService.exchangeToken(c.env, (() => {
            const normalized = normalizeTokenRequest(rawBody, c.req.header("Authorization"));
            return {
              grant_type: "authorization_code" as const,
              client_id: normalized.clientId,
              client_secret: normalized.secret,
              code: normalized.code,
              redirect_uri: normalized.redirectUri,
              code_verifier: normalized.verifier,
            };
          })());
    c.header("Cache-Control", "no-store");
    c.header("Pragma", "no-cache");
    return c.json(tokenResult, 200);
  } catch (err: any) {
    if (err instanceof OAuthProtocolError) {
      if (err.status === 401) c.header("WWW-Authenticate", 'Basic realm="VNTEZ IAM"');
      return c.json({ error: err.error, error_description: err.message }, err.status);
    }
    if (err instanceof HTTPException) {
      return c.json(
        {
          error: "invalid_grant",
          error_description: err.message,
        },
        err.status,
      );
    }
    return c.json(
      {
        error: "server_error",
        error_description: "Token operation failed",
      },
      500,
    );
  }
});

/**
 * GET/POST /oauth/userinfo: Lấy thông tin tài khoản người dùng qua Bearer Token
 * Hỗ trợ X-App-Id header hoặc ?app_id query param để trả về role/permission
 */
const handleUserInfo = async (c: any) => {
  c.header("Cache-Control", "no-store");
  c.header("Pragma", "no-cache");
  const authHeader = c.req.header("Authorization");
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return c.json(
      {
        error: "unauthorized",
        error_description: "Thiếu Bearer access token trong Authorization header",
      },
      401,
    );
  }

  const token = authHeader.substring(7).trim();
  
  // Lấy app_id từ X-App-Id header hoặc query param ?app_id
  const appId = c.req.header("X-App-Id") || c.req.query("app_id");
  if (c.req.header("X-App-Id") && c.req.query("app_id") && c.req.header("X-App-Id") !== c.req.query("app_id")) return c.json({ error: "invalid_token" }, 401);
  
  try {
    const userInfo = await OAuthService.getUserInfo(c.env, token, appId);
    return c.json(userInfo, 200);
  } catch (err: any) {
    if (err instanceof HTTPException) {
      return c.json(
        {
          error: err.status === 503 ? "temporarily_unavailable" : "invalid_token",
          error_description: "User information verification failed",
        },
        err.status,
      );
    }
    return c.json(
      {
        error: "server_error",
        error_description: "User information verification failed",
      },
      500,
    );
  }
};

oauthRoutes.post("/analytics/authorize", async (c) => {
  c.header("Cache-Control", "no-store");
  c.header("Pragma", "no-cache");

  const authorization = c.req.header("Authorization")?.trim() ?? "";
  const token = /^Bearer\s+([^\s]+)$/i.exec(authorization)?.[1];
  if (!token) return c.json({ error: "unauthorized" }, 401);

  const body = await c.req.json().catch(() => null) as { app_id?: unknown; action?: unknown } | null;
  const appId = typeof body?.app_id === "string" ? body.app_id : "";
  const action = body?.action;
  if (!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(appId) || (action !== "read" && action !== "write")) {
    return c.json({ error: "invalid_request" }, 400);
  }

  try {
    const allowed = await OAuthService.authorizeAppAnalytics(c.env, token, appId, action);
    return c.json({ allowed });
  } catch (error) {
    if (error instanceof HTTPException) {
      const status = error.status === 401 ? 401 : error.status === 403 ? 403 : 503;
      return c.json({ error: status === 401 ? "invalid_token" : "temporarily_unavailable" }, status);
    }
    return c.json({ error: "temporarily_unavailable" }, 503);
  }
});

oauthRoutes.get("/userinfo", handleUserInfo);
oauthRoutes.post("/userinfo", handleUserInfo);

oauthRoutes.post("/revoke", async (c) => {
  c.header("Cache-Control", "no-store");
  c.header("Pragma", "no-cache");
  try {
    const rawBody = await readTokenBody(c.req.raw);
    const token = typeof rawBody.token === "string" ? rawBody.token.trim() : "";
    const clientId = typeof rawBody.client_id === "string" ? rawBody.client_id.trim() : undefined;
    if (token) {
      await OAuthService.revokeToken(c.env, token, clientId);
    }
  } catch {
    // Per RFC 7009, revocation returns 200 even for unknown/invalid tokens
  }
  return c.json({ ok: true }, 200);
});

/**
 * GET/POST /oauth/logout: Endpoint đăng xuất tập trung OpenID Connect RP-Initiated Logout
 */
oauthRoutes.get("/logout", (c) => {
  const webUrl = c.env.NEXT_PUBLIC_WEB_URL || "https://vntez-iam.vercel.app";
  const redirectUrl =
    c.req.query("post_logout_redirect_uri") ||
    c.req.query("redirect_url") ||
    c.req.query("return_to");

  const targetUrl = new URL("/auth/logout", webUrl);
  const safe = safeNavigationTarget(redirectUrl, c.env.NEXT_PUBLIC_WEB_URL, c.env.NEXT_PUBLIC_IAM_ALLOWED_RETURN_URLS);
  if (safe) targetUrl.searchParams.set("redirect_url", safe);
  return c.redirect(targetUrl.toString(), 302);
});

oauthRoutes.post("/logout", async (c) => {
  const body = await c.req.json().catch(() => ({}));
  const redirectUrl =
    body.post_logout_redirect_uri ||
    body.redirect_url ||
    c.req.query("redirect_url");

  return c.json(
    {
      ok: true,
      message: "Đăng xuất thành công",
      redirect_url: safeNavigationTarget(redirectUrl, c.env.NEXT_PUBLIC_WEB_URL, c.env.NEXT_PUBLIC_IAM_ALLOWED_RETURN_URLS),
    },
    200,
  );
});
