import { hashClientSecret } from "../security/credentials";
import { ADMIN_CLIENT_FIELDS, AUTH_CLIENT_FIELDS, adminClientDTO, assertClientWrite, assertClientSecurity } from "../security/clients";
import { HTTPException } from "hono/http-exception";
import type { Bindings } from "../types/bindings";
import type { CreateClientInput } from "../schemas/oauth.schema";
type AdminClientDTO = ReturnType<typeof adminClientDTO>;
import { getSupabaseAdmin } from "../utils/supabase";
import { generateRandomString } from "../utils/crypto";

export class ClientService {
  /**
   * Lấy danh sách toàn bộ Ứng dụng từ bảng apps
   */
  static async listClients(env: Bindings): Promise<AdminClientDTO[]> {
    const supabase = getSupabaseAdmin(env);
    const { data, error } = await supabase
      .from("apps")
      .select(ADMIN_CLIENT_FIELDS)
      .order("created_at", { ascending: false });

    if (error) {
      throw new HTTPException(500, { message: `Lỗi truy vấn apps: ${error.message}` });
    }

    return (data || []).map(adminClientDTO);
  }

  /**
   * Lấy chi tiết ứng dụng theo app_id / id
   */
  static async getClient(env: Bindings, appId: string): Promise<AdminClientDTO | null> {
    const supabase = getSupabaseAdmin(env);
    const { data, error } = await supabase
      .from("apps")
      .select(ADMIN_CLIENT_FIELDS)
      .eq("id", appId)
      .maybeSingle<AdminClientDTO>();

    if (error) {
      throw new HTTPException(500, { message: `Lỗi truy vấn app: ${error.message}` });
    }

    if (!data) return null;
    return adminClientDTO(data);
  }

  /**
   * Tạo Ứng dụng mới trong bảng apps
   */
  static async createClient(
    env: Bindings,
    input: CreateClientInput,
  ): Promise<{ client: AdminClientDTO; generatedSecret: string | null }> {
    const supabase = getSupabaseAdmin(env);
    const rawId = (input as any).id || (input as any).app_id || (input as any).client_id;
    const appId = rawId ? String(rawId).trim() : `vntez_${generateRandomString(12)}`;

    let generatedSecret: string | null = null;
    let clientSecretHash: string | null = null;

    if (input.is_confidential) {
      generatedSecret = `vntez_sec_${generateRandomString(24)}`;
      clientSecretHash = await hashClientSecret(generatedSecret);
    }

    const payload: Record<string, any> = {
      id: appId,
      client_type: input.is_confidential ? "confidential" : "public",
      app_secret: clientSecretHash,
      name: input.name,
      description: input.description || "",
      redirect_uris: input.redirect_uris,
      status: "active",
      is_internal: input.is_internal || false,
    };

    if (clientSecretHash) payload.app_secret = clientSecretHash;
    if (input.description) payload.description = input.description;
    if (input.logo_url) payload.avatar_url = input.logo_url;

    assertClientSecurity(payload);
    const { data, error } = await supabase.from("apps").insert([payload])
      .select(AUTH_CLIENT_FIELDS).single();
    if (error || !data) throw new HTTPException(503, { message: "Client registration failed; verify required database schema" });
    assertClientWrite(data, payload);
    return { client: adminClientDTO(data), generatedSecret };
  }

  /**
   * Xóa Ứng dụng khỏi bảng apps
   */
  static async deleteClient(env: Bindings, appId: string): Promise<boolean> {
    const supabase = getSupabaseAdmin(env);
    const { error } = await supabase
      .from("apps")
      .delete()
      .eq("id", appId);

    if (error) {
      throw new HTTPException(500, { message: `Lỗi khi xóa app: ${error.message}` });
    }

    return true;
  }
}
