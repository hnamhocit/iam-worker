/**
 * Định nghĩa Cloudflare Workers Bindings & Hono Context Variables
 */
export interface Bindings {
  // Environment identifier
  ENVIRONMENT?: string;

  // Domain & Client Origins
  NEXT_PUBLIC_SITE_URL: string;
  NEXT_PUBLIC_WEB_URL?: string;
  ALLOWED_ORIGINS?: string;
  NEXT_PUBLIC_IAM_ALLOWED_RETURN_URLS?: string;

  // Supabase Configuration
  NEXT_PUBLIC_SUPABASE_URL: string;
  SUPABASE_SERVICE_ROLE_KEY?: string;
  NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY?: string;

  // JWT & Security Secrets
  VNTEZ_JWT_SECRET?: string;
  VNTEZ_JWT_ISSUER: string;
  VNTEZ_JWT_PRIVATE_KEY?: string;
  VNTEZ_JWT_PUBLIC_KEY?: string;

  // Cloudflare Storage Bindings (Optional)
  OAUTH_CACHE?: KVNamespace;

  // VNTEZ IAM Configuration
  NEXT_PUBLIC_VNTEZ_IAM_URL: string;
  NEXT_PUBLIC_VNTEZ_CLIENT_ID: string;
  NEXT_PUBLIC_VNTEZ_REDIRECT_URI: string;
  VNTEZ_CLIENT_SECRET?: string; // Only for backend/SSR apps
}

export interface Variables {
  requestId: string;
  startTime: number;
  user?: {
    id: string;
    email?: string;
    name?: string;
    avatar?: string | null;
  };
}

export interface AppEnv {
  Bindings: Bindings;
  Variables: Variables;
}
