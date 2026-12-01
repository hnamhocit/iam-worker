import { createClient, type SupabaseClient } from "@supabase/supabase-js";
import type { Bindings } from "../types/bindings";

/**
 * Kiểm tra xem môi trường đã được cấp Supabase Key hợp lệ chưa
 */
export function isSupabaseConfigured(env: Bindings): boolean {
  return Boolean(
    env.NEXT_PUBLIC_SUPABASE_URL &&
      (env.SUPABASE_SERVICE_ROLE_KEY || env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY)
  );
}

/**
 * Khởi tạo Supabase Admin Client scoped theo request environment bindings.
 * Missing service-role configuration fails closed.
 */
export function getSupabaseAdmin(env: Bindings): SupabaseClient {
  const url = env.NEXT_PUBLIC_SUPABASE_URL;
  const key = env.SUPABASE_SERVICE_ROLE_KEY;
  if (!url || !key) throw new Error("Supabase administrative configuration missing");

  return createClient(url, key, {
    auth: {
      autoRefreshToken: false,
      persistSession: false,
    },
  });
}
