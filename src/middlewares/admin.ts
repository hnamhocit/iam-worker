import type { MiddlewareHandler } from "hono";
import type { AppEnv } from "../types/bindings";
import { getSupabaseAdmin } from "../utils/supabase";
import { hasGlobalAdminMembership } from "../security/admin";

export const requireGlobalAdmin: MiddlewareHandler<AppEnv> = async (c, next) => {
  const match = /^Bearer ([^\s]+)$/.exec(c.req.header("Authorization") || "");
  if (!match) return c.json({ error: "unauthorized" }, 401);
  try {
    const db = getSupabaseAdmin(c.env);
    const { data, error } = await db.auth.getUser(match[1]);
    if (error || !data.user) return c.json({ error: "unauthorized" }, 401);
    if (!await hasGlobalAdminMembership(db, data.user)) return c.json({ error: "forbidden" }, 403);
    c.set("user", { id: data.user.id });
  } catch {
    return c.json({ error: "administrative_authentication_unavailable" }, 503);
  }
  await next();
};
