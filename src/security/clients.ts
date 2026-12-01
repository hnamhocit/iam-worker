import { validRedirectUri } from "./oauth";
export const PUBLIC_CLIENT_FIELDS = "id,name,avatar_url,description";
export const ADMIN_CLIENT_FIELDS = "id,name,redirect_uris,avatar_url,description,status,is_internal,client_type,created_at,updated_at";
export const AUTH_CLIENT_FIELDS = ADMIN_CLIENT_FIELDS + ",app_secret";
export type ClientType = "public" | "confidential";
export function publicClientDTO(row: any) {
  return { id: row.id, name: row.name, logo_url: row.avatar_url ?? null, description: row.description ?? null };
}
export function adminClientDTO(row: any) {
  return { ...publicClientDTO(row), client_id: row.id, redirect_uris: row.redirect_uris,
    status: row.status, is_internal: row.is_internal, client_type: row.client_type,
    created_at: row.created_at, updated_at: row.updated_at };
}
export function assertClientSecurity(row: any): void {
  if (!row || !["public", "confidential"].includes(row.client_type) ||
      !["active", "inactive"].includes(row.status) || typeof row.is_internal !== "boolean" ||
      !Array.isArray(row.redirect_uris) || !row.redirect_uris.length || !row.redirect_uris.every((uri: unknown) => validRedirectUri(uri, row.client_type)) ||
      !("app_secret" in row) ||
      (row.client_type === "public" ? row.app_secret !== null :
        typeof row.app_secret !== "string" || !/^sha256:v1:[0-9a-f]{64}$/.test(row.app_secret))) {
    throw new Error("Client security schema or credential format incompatible; operator migration required");
  }
}
export function assertClientWrite(row: any, expected: any): void {
  assertClientSecurity(row);
  for (const key of ["id", "client_type", "app_secret", "status", "is_internal", "redirect_uris"]) {
    if (JSON.stringify(row[key]) !== JSON.stringify(expected[key])) throw new Error("Client registration security fields were not persisted");
  }
}
