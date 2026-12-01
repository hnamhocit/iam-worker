import type { SupabaseClient, User } from "@supabase/supabase-js";

export class SecurityResolutionError extends Error {
  constructor(public status: 401 | 503, message: string) { super(message); }
}

/** Only the current Auth Admin record establishes identity; JWT profile claims are not a fallback. */
export async function requireActiveIdentity(db: SupabaseClient, subject: string): Promise<User> {
  let result;
  try { result = await db.auth.admin.getUserById(subject); }
  catch { throw new SecurityResolutionError(503, "Identity verification unavailable"); }
  const { data, error } = result;
  if (error) {
    const status = Number(error.status);
    throw new SecurityResolutionError(status === 404 ? 401 : 503, "Identity verification failed");
  }
  const user = data?.user;
  const state = user as (User & { banned_until?: string; deleted_at?: string }) | null;
  const banned = state?.banned_until;
  if (!user || user.id !== subject || user.role !== "authenticated" || user.is_anonymous || state?.deleted_at ||
      (banned && (!Number.isFinite(Date.parse(banned)) || Date.parse(banned) > Date.now()))) {
    throw new SecurityResolutionError(401, "Identity is unavailable or revoked");
  }
  return user;
}
