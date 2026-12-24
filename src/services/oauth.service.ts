import { resolveUserInfo } from "../security/userinfo";
import { SecurityResolutionError } from "../security/identity";
import { canAccessAppAnalytics } from "../security/app-analytics-access";
import { exchangeAuthorizationCode } from "../security/exchange";
import { normalizeTokenRequest } from "../security/oauth";
import {
  exchangeRefreshToken,
  normalizeRefreshRequest,
  revokeRefreshToken,
} from "../security/refresh-tokens";
import { HTTPException } from "hono/http-exception";
import type { Bindings } from "../types/bindings";
import type { TokenRequestInput } from "../schemas/oauth.schema";
import type {
  TokenResponse,
  UserInfoResponse,
} from "../types/oauth";
import { getSupabaseAdmin } from "../utils/supabase";
import { signAccessToken, verifyAccessToken } from "../utils/jwt";

export class OAuthService {
  static async authorizeAppAnalytics(
    env: Bindings,
    token: string,
    appId: string,
    action: "read" | "write",
  ): Promise<boolean> {
    const claims = await verifyAccessToken(env, token, "vntez").catch(() => {
      throw new HTTPException(401, { message: "Access token is invalid" });
    });

    try {
      return await canAccessAppAnalytics(getSupabaseAdmin(env), claims.sub, appId, action);
    } catch (error) {
      const status = error instanceof SecurityResolutionError ? error.status : 503;
      throw new HTTPException(status, { message: "Analytics permission verification failed" });
    }
  }

  /**
   * Đổi Authorization Code lấy Access Token
   * Hỗ trợ cả app_id (mới) và client_id (legacy)
   */
  static async exchangeToken(
    env: Bindings,
    input: TokenRequestInput,
  ): Promise<TokenResponse> {
    return exchangeAuthorizationCode(getSupabaseAdmin(env), normalizeTokenRequest(input),
      (userId, clientId) => signAccessToken(env, { userId, clientId }));
  }

  static async refreshToken(
    env: Bindings,
    rawBody: Record<string, unknown>,
    authorization?: string | null,
  ): Promise<TokenResponse> {
    return exchangeRefreshToken(
      getSupabaseAdmin(env),
      normalizeRefreshRequest(rawBody, authorization),
      (userId, clientId) => signAccessToken(env, { userId, clientId }),
    );
  }

  static async revokeToken(
    env: Bindings,
    token: string,
    clientId?: string,
  ): Promise<void> {
    await revokeRefreshToken(getSupabaseAdmin(env), token, clientId);
  }

  /**
   * Truy vấn thông tin người dùng từ Bearer Token
   * Hỗ trợ role/permission dựa trên app_id (từ X-App-Id header hoặc query param)
   */
  static async getUserInfo(
    env: Bindings,
    token: string,
    appId?: string,
  ): Promise<UserInfoResponse> {
    const claims = await verifyAccessToken(env, token, appId).catch(() => {
      throw new HTTPException(401, {
        message: "Access token đã hết hạn hoặc chữ ký không hợp lệ",
      });
    });

    try { return await resolveUserInfo(getSupabaseAdmin(env), claims.sub, claims.aud); }
    catch (error) {
      throw new HTTPException(error instanceof SecurityResolutionError ? error.status : 503,
        { message: "User information verification failed" });
    }
  }
}
