import type { SupabaseClient } from "@supabase/supabase-js";
import { requireActiveIdentity, SecurityResolutionError } from "./identity";
import { resolvePermissions } from "./permissions";

export async function resolveUserInfo(db: SupabaseClient, subject: string, audience: string) {
  const user = await requireActiveIdentity(db, subject);
  let result;
  try { result = await db.from("apps").select("id,status,client_type").eq("id", audience).maybeSingle(); }
  catch { throw new SecurityResolutionError(503, "Application verification unavailable"); }
  if (result.error) throw new SecurityResolutionError(503, "Application verification unavailable");
  if (!result.data || result.data.id !== audience || result.data.status !== "active" ||
      !["public", "confidential"].includes(result.data.client_type)) throw new SecurityResolutionError(401, "Application is unavailable");
  const access = await resolvePermissions(db, user.id, audience);
  const meta = user.user_metadata || {};
  const avatar = typeof meta.avatar_url === "string" ? meta.avatar_url : typeof meta.picture === "string" ? meta.picture : null;
  return { sub: user.id, email: user.email, email_verified: Boolean(user.email_confirmed_at),
    name: typeof meta.full_name === "string" ? meta.full_name : typeof meta.name === "string" ? meta.name : user.email?.split("@")[0] || "User",
    avatar, picture: avatar, ...access, app_id: audience };
}
