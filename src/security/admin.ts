import type { SupabaseClient, User } from "@supabase/supabase-js";
import { requireActiveIdentity } from "./identity";
import { resolvePermissions } from "./permissions";

export async function hasGlobalAdminMembership(db: SupabaseClient, user: User | null): Promise<boolean> {
  if (!user || user.role !== "authenticated" || user.is_anonymous) return false;
  await requireActiveIdentity(db, user.id);
  const access = await resolvePermissions(db, user.id, null);
  return access.roles.includes("admin");
}
