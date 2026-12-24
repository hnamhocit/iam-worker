import type { SupabaseClient } from "@supabase/supabase-js";
import { SecurityResolutionError } from "./identity";

export function hasPermission(permissions: string[], required: string): boolean {
  return permissions.some((granted) => {
    if (granted === required || granted === "*" || granted === "*:*") return true;
    const grantedParts = granted.split(":");
    const requiredParts = required.split(":");
    return grantedParts.length === requiredParts.length &&
      grantedParts.every((part, index) => part === "*" || part === requiredParts[index]);
  });
}

/** Scope comes from a verified token audience, or an explicit internal global-management call. */
export async function resolvePermissions(db: SupabaseClient, userId: string, appId: string | null) {
  try {
    let query = db.from("iam_user_roles").select("role_id,app_id").eq("user_id", userId);
    query = appId === null ? query.is("app_id", null) : query.eq("app_id", appId);
    const { data: memberships, error } = await query;
    if (error || !Array.isArray(memberships)) throw new Error();
    if (memberships.some(r => r.app_id !== appId || typeof r.role_id !== "string" || !r.role_id)) throw new Error();
    const ids = [...new Set(memberships.map(r => r.role_id as string))];
    if (!ids.length) return { app_id: appId, role: undefined, roles: [] as string[], permissions: [] as string[] };
    // Role names are not identifiers. Never synthesize role IDs or fall back to unscoped names.
    const { data: definitions, error: roleError } = await db.from("iam_roles")
      .select("id,app_id").in("id", ids);
    if (roleError || !Array.isArray(definitions) || definitions.length !== ids.length ||
        definitions.some(r => !ids.includes(r.id) || r.app_id !== appId) || new Set(definitions.map(r => r.id)).size !== ids.length) throw new Error();
    const { data: grants, error: permissionError } = await db.from("iam_role_permissions")
      .select("role_id,permission").in("role_id", ids);
    if (permissionError || !Array.isArray(grants) || grants.some(r => !ids.includes(r.role_id) || typeof r.permission !== "string" || !r.permission)) throw new Error();
    const roles = ids.map(id => appId !== null && id.startsWith(`${appId}:`) ? id.slice(appId.length + 1) : id);
    return { app_id: appId, role: roles[0], roles,
      permissions: [...new Set(grants.map(r => r.permission as string))] };
  } catch { throw new SecurityResolutionError(503, "Trusted permission resolution unavailable"); }
}
