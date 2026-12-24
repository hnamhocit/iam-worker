import type { SupabaseClient } from "@supabase/supabase-js";
import { requireActiveIdentity, SecurityResolutionError } from "./identity";
import { hasPermission, resolvePermissions } from "./permissions";

const CONSOLE_APP_ID = "vntez";

export async function canAccessAppAnalytics(
  db: SupabaseClient,
  userId: string,
  appId: string,
  action: "read" | "write",
): Promise<boolean> {
  let stage = "identity";
  try {
    await requireActiveIdentity(db, userId);

    stage = "global_role_and_app_lookup";
    const [{ data: globalRoles, error: rolesError }, { data: app, error: appError }] = await Promise.all([
      db.from("iam_user_roles").select("role_id,app_id").eq("user_id", userId).is("app_id", null),
      db.from("apps").select("id,status,owner_id").eq("id", appId).maybeSingle(),
    ]);

    if (rolesError || !Array.isArray(globalRoles) || globalRoles.some((role) =>
      role.app_id !== null || typeof role.role_id !== "string" || !role.role_id)) {
      throw new SecurityResolutionError(503, "Global role verification unavailable");
    }
    if (appError) throw new SecurityResolutionError(503, "Application verification unavailable");
    if (!app || app.id !== appId || app.status !== "active") return false;

    if (globalRoles.some((role) => role.role_id === "admin")) return true;

    stage = "app_permission_lookup";
    const [consoleAccess, appAccess] = await Promise.all([
      resolvePermissions(db, userId, CONSOLE_APP_ID),
      resolvePermissions(db, userId, appId),
    ]);

    const isConsoleAnalyticsAdmin = hasPermission(consoleAccess.permissions, "analytics:admin");
    const hasAppPermission = hasPermission(appAccess.permissions, `analytics:${action}`);
    const ownsApp = globalRoles.some((role) => role.role_id === "developer") && app.owner_id === userId;

    return isConsoleAnalyticsAdmin || hasAppPermission || ownsApp;
  } catch (error) {
    const code = typeof error === "object" && error !== null && "code" in error && typeof error.code === "string"
      ? error.code
      : undefined;
    console.error(JSON.stringify({
      event: "iam_analytics_authorization_failed",
      stage,
      ...(code ? { code } : {}),
    }));
    throw error;
  }
}
