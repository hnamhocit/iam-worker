import { Hono } from "hono";
import type { AppEnv } from "./types/bindings";
import { customCors } from "./middlewares/cors";
import { requestLogger } from "./middlewares/logger";
import { errorHandler, notFoundHandler } from "./middlewares/error";

// Import Route Handlers
import { wellKnownRoutes } from "./routes/well-known.route";
import { oauthRoutes } from "./routes/oauth.route";
import { clientsRoutes } from "./routes/clients.route";
import { permissionsRoutes } from "./routes/permissions.route";
import { configRoutes } from "./routes/config/remote-config.route";

import { requireGlobalAdmin } from "./middlewares/admin";

const app = new Hono<AppEnv>();

// 1. Middlewares toàn cục
app.use("*", requestLogger());
app.use("*", customCors());

// Protect the complete management namespaces, including future methods/routes.
for (const prefix of ["/api/clients", "/api/apps", "/api/iam"]) {
  app.use(prefix, requireGlobalAdmin);
  app.use(`${prefix}/*`, requireGlobalAdmin);
}

// 2. Trang chủ - API Discovery (Pure JSON, No HTML)
app.get("/", (c) => {
  const issuer = c.env.NEXT_PUBLIC_SITE_URL || "https://iam.hnamhocit.workers.dev";
  const webUrl = c.env.NEXT_PUBLIC_WEB_URL || "https://vntez-iam.vercel.app";

  return c.json({
    ok: true,
    service: "iam",
    name: "HNam IAM Service",
    version: "2.0.0",
    status: "online",
    environment: c.env.ENVIRONMENT || "production",
    issuer,
    webUrl,
    endpoints: {
      health: `${issuer}/health`,
      openid_configuration: `${issuer}/.well-known/openid-configuration`,
      jwks: `${issuer}/.well-known/jwks.json`,
      token: `${issuer}/oauth/token`,
      userinfo: `${issuer}/oauth/userinfo`,
      analytics_authorize: `${issuer}/oauth/analytics/authorize`,
      authorize: `${issuer}/oauth/authorize`,
      logout: `${issuer}/oauth/logout`,
      clients: `${issuer}/api/clients`,
      iam_matrix: `${issuer}/api/iam/matrix`,
      iam_roles: `${issuer}/api/iam/roles`,
      iam_evaluate: `${issuer}/api/iam/evaluate`,
    },
    docs: "https://workers-hub.hnamhocit.workers.dev/workers/iam/overview/",
    timestamp: new Date().toISOString(),
  });
});

// 3. Health check endpoint
app.get("/health", (c) => {
  return c.json({
    ok: true,
    service: "iam",
    status: "healthy",
    domain: "iam.hnamhocit.workers.dev",
    environment: c.env.ENVIRONMENT || "production",
    timestamp: new Date().toISOString(),
  });
});

// 4. Gắn các Route Handlers
const routes = app
  .route("/.well-known", wellKnownRoutes)
  .route("/oauth", oauthRoutes)
  .route("/api/clients", clientsRoutes)
  .route("/api/apps", clientsRoutes)
  .route("/api/iam", permissionsRoutes)
  .route("/api/remote-config", configRoutes);

// 5. Xử lý lỗi & 404 tập trung
app.onError(errorHandler);
app.notFound(notFoundHandler);

// 6. Export App cho Cloudflare Workers Fetch Handler
export default app;

// 7. Export Type cho Hono RPC Client
export type AppType = typeof routes;
