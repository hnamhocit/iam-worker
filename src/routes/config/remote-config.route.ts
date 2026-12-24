import { Hono } from "hono";
import { createClient } from "@supabase/supabase-js";
import type { AppEnv } from "../../types/bindings";

const configRoutes = new Hono<AppEnv>();
const ENVIRONMENTS = new Set(["development", "staging", "production"]);

function publicConfig(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(publicConfig);
  if (value && typeof value === "object") {
    const result: Record<string, unknown> = {};
    for (const [key, child] of Object.entries(value)) {
      const normalized = key.replace(/[^a-z0-9]/gi, "").toLowerCase();
      if (/(secret|token|password|privatekey|apikey|credential|authorization)/.test(normalized)) continue;
      result[key] = publicConfig(child);
    }
    return result;
  }
  return value;
}

configRoutes.get("/:app_id", async (c) => {
  const appId = c.req.param("app_id");
  const environment = c.req.query("environment") || "production";
  if (!ENVIRONMENTS.has(environment)) return c.json({ error: "Unsupported Remote Config environment" }, 400);
  const supabase = createClient(
    c.env.NEXT_PUBLIC_SUPABASE_URL,
    c.env.SUPABASE_SERVICE_ROLE_KEY!
  );

  // 1. Kiểm tra app
  const { data: app, error: appError } = await supabase
    .from("apps")
    .select("id")
    .eq("id", appId)
    .eq("status", "active")
    .single();

  if (appError || !app) {
    return c.json({ error: "App not found or inactive" }, 404);
  }

  const { data: release, error: releaseError } = await supabase
    .from("app_remote_config_versions")
    .select("config, is_enabled")
    .eq("app_id", appId)
    .eq("environment", environment)
    .order("id", { ascending: false })
    .limit(1)
    .maybeSingle();

  if (!releaseError && release) {
    c.header("Cache-Control", "public, max-age=60, s-maxage=300");
    return c.json({ enabled: release.is_enabled, config: publicConfig(release.config) });
  }

  if (releaseError && releaseError.code !== "42P01") {
    return c.json({ error: "Remote Config is unavailable" }, 503);
  }
  if (environment !== "production") {
    c.header("Cache-Control", "public, max-age=60, s-maxage=300");
    return c.json({ enabled: false, config: {} });
  }

  // Keep production reads working before the version table migration is applied.
  const { data: record, error: configError } = await supabase
    .from("app_remote_configs")
    .select("is_enabled, config")
    .eq("app_id", appId)
    .single();

  c.header("Cache-Control", "public, max-age=60, s-maxage=300");

  if (configError || !record || !record.is_enabled) {
    return c.json({ enabled: false, config: {} });
  }

  return c.json({ enabled: true, config: publicConfig(record.config) });
});

export { configRoutes };
