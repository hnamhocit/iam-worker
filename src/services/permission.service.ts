import { resolvePermissions } from "../security/permissions";
import { requireActiveIdentity } from "../security/identity";
import { HTTPException } from "hono/http-exception";
import type { Bindings } from "../types/bindings";
import type {
  CreateRoleInput,
  PermissionMatrixResponse,
  ResourceAction,
  ResourceDef,
  RoleDef,
} from "../types/permissions";
import { getSupabaseAdmin } from "../utils/supabase";

// 1. Danh mục Actions chuẩn
export const STANDARD_ACTIONS: ResourceAction[] = [
  { key: "create", label: "Tạo mới", scope: "none" },
  { key: "read:self", label: "Xem của mình", scope: "self" },
  { key: "read:all", label: "Xem tất cả", scope: "all" },
  { key: "update:self", label: "Sửa của mình", scope: "self" },
  { key: "update:all", label: "Sửa tất cả", scope: "all" },
  { key: "delete:self", label: "Xóa của mình", scope: "self" },
  { key: "delete:all", label: "Xóa bất kỳ", scope: "all" },
];

// 2. Danh mục Resources chuẩn
export const STANDARD_RESOURCES: ResourceDef[] = [
  {
    id: "users",
    name: "Tài khoản người dùng",
    description: "Quản lý hồ sơ, tài khoản và danh tính thành viên",
    actions: STANDARD_ACTIONS,
  },
  {
    id: "files",
    name: "Tệp tin & R2 Storage",
    description: "Lưu trữ đám mây, presigned URL upload & download",
    actions: STANDARD_ACTIONS,
  },
  {
    id: "messages",
    name: "Tin nhắn & TeleBot",
    description: "Gửi thông báo, tin nhắn Telegram và quản lý bot",
    actions: [
      { key: "create", label: "Gửi tin / Broadcast", scope: "none" },
      { key: "read:all", label: "Xem lịch sử gửi", scope: "all" },
      { key: "delete:all", label: "Hủy tin / Thu hồi", scope: "all" },
    ],
  },
  {
    id: "clients",
    name: "OAuth 2.0 Clients",
    description: "Đăng ký ứng dụng bên thứ 3 và cấp Client Secret",
    actions: STANDARD_ACTIONS,
  },
  {
    id: "roles",
    name: "Vai trò & Phân quyền IAM",
    description: "Cấu hình Ma trận quyền và gán quyền người dùng",
    actions: [
      { key: "create", label: "Tạo Role mới", scope: "none" },
      { key: "read:all", label: "Xem Ma trận quyền", scope: "all" },
      { key: "update:all", label: "Sửa Ma trận quyền", scope: "all" },
      { key: "delete:all", label: "Xóa Role", scope: "all" },
    ],
  },
];

// 3. Hệ thống Roles mặc định có sẵn (Built-in Roles)
export const DEFAULT_ROLES: RoleDef[] = [
  {
    id: "admin",
    name: "Quản trị viên (Admin)",
    description: "Toàn quyền kiểm soát mọi tài nguyên trên hệ thống",
    is_system: true,
    permissions: [
      "*:*",
      "users:create", "users:read:all", "users:update:all", "users:delete:all",
      "files:create", "files:read:all", "files:update:all", "files:delete:all",
      "messages:create", "messages:read:all", "messages:delete:all",
      "clients:create", "clients:read:all", "clients:update:all", "clients:delete:all",
      "roles:create", "roles:read:all", "roles:update:all", "roles:delete:all",
    ],
  },
  {
    id: "developer",
    name: "Lập trình viên (Developer)",
    description: "Toàn quyền với Storage, TeleBot, OAuth Clients; chỉ sửa profile của mình",
    is_system: true,
    permissions: [
      "users:read:self", "users:update:self",
      "files:create", "files:read:all", "files:update:self", "files:delete:self",
      "messages:create", "messages:read:all",
      "clients:create", "clients:read:all", "clients:update:self", "clients:delete:self",
      "roles:read:all",
    ],
  },
  {
    id: "member",
    name: "Thành viên (Member)",
    description: "Chỉ quản lý tài nguyên của chính mình (Self scope)",
    is_system: true,
    permissions: [
      "users:read:self",
      "users:update:self",
      "files:create",
      "files:read:self",
      "files:delete:self",
    ],
  },
  {
    id: "viewer",
    name: "Người xem (Viewer)",
    description: "Chỉ được xem thông tin công khai hoặc dữ liệu được chỉ định",
    is_system: true,
    permissions: [
      "users:read:self",
      "files:read:all",
      "messages:read:all",
    ],
  },
];

export class PermissionService {
  /**
   * Lấy cấu trúc Ma trận phân quyền đầy đủ cho Admin UI hiển thị bảng Checkbox
   */
  static async getMatrix(env: Bindings): Promise<PermissionMatrixResponse> {
    const roles = await this.listRoles(env);
    return {
      resources: STANDARD_RESOURCES,
      roles,
      allActions: STANDARD_ACTIONS,
    };
  }

  /**
   * Lấy danh sách Roles (kết hợp Built-in và Database Custom Roles)
   */
  static async listRoles(env: Bindings): Promise<RoleDef[]> {
    try {
      const db = getSupabaseAdmin(env);
      const { data: roles, error } = await db.from("iam_roles").select("id,name,description,app_id").is("app_id", null);
      if (error || !Array.isArray(roles) || roles.some(r => r.app_id !== null)) throw new Error();
      if (!roles.length) return [];
      const ids = roles.map(r => r.id);
      const { data: grants, error: grantError } = await db.from("iam_role_permissions").select("role_id,permission").in("role_id", ids);
      if (grantError || !Array.isArray(grants) || grants.some(g => !ids.includes(g.role_id) || typeof g.permission !== "string")) throw new Error();
      return roles.map(r => ({ id: r.id, name: r.name, description: r.description || "",
        is_system: DEFAULT_ROLES.some(def => def.id === r.id),
        permissions: grants.filter(g => g.role_id === r.id).map(g => g.permission) }));
    } catch { throw new HTTPException(503, { message: "Trusted role resolution unavailable" }); }
  }

  /**
   * Tạo hoặc Cập nhật Role với danh sách Permission keys được tích chọn trên Ma trận
   */
  static async createOrUpdateRole(env: Bindings, input: CreateRoleInput & { id?: string }): Promise<RoleDef> {
    const id = input.id || input.name.toLowerCase().replace(/[^a-z0-9]/g, "_");
    const db = getSupabaseAdmin(env);
    try {
      const { data: existing, error } = await db.from("iam_roles").select("id,app_id").eq("id", id).maybeSingle();
      if (error || (existing && existing.app_id !== null)) throw new Error();
      const row = { id, name: input.name, description: input.description || "", app_id: null, updated_at: new Date().toISOString() };
      assertWrite(existing ? await db.from("iam_roles").update(row).eq("id", id).is("app_id", null)
        : await db.from("iam_roles").insert(row));
      assertWrite(await db.from("iam_role_permissions").delete().eq("role_id", id));
      if (input.permissions.length) assertWrite(await db.from("iam_role_permissions").insert(input.permissions.map(permission => ({ role_id: id, permission }))));
      return { id, name: row.name, description: row.description, is_system: DEFAULT_ROLES.some(r => r.id === id), permissions: input.permissions };
    } catch { throw new HTTPException(503, { message: "Global role write failed" }); }
  }

  static async deleteRole(env: Bindings, roleId: string): Promise<boolean> {
    if (DEFAULT_ROLES.some(r => r.id === roleId)) throw new HTTPException(400, { message: "System roles cannot be deleted" });
    const db = getSupabaseAdmin(env);
    try {
      await assertGlobalRoles(db, [roleId]);
      assertWrite(await db.from("iam_user_roles").delete().eq("role_id", roleId).is("app_id", null));
      assertWrite(await db.from("iam_role_permissions").delete().eq("role_id", roleId));
      assertWrite(await db.from("iam_roles").delete().eq("id", roleId).is("app_id", null));
      return true;
    } catch { throw new HTTPException(503, { message: "Global role deletion failed" }); }
  }

  static async assignUserRoles(env: Bindings, userId: string, roleIds: string[]): Promise<string[]> {
    const db = getSupabaseAdmin(env);
    try {
      await requireActiveIdentity(db, userId);
      await assertGlobalRoles(db, roleIds);
      assertWrite(await db.from("iam_user_roles").delete().eq("user_id", userId).is("app_id", null));
      if (roleIds.length) assertWrite(await db.from("iam_user_roles").insert([...new Set(roleIds)].map(role_id => ({ user_id: userId, role_id, app_id: null }))));
      return [...new Set(roleIds)];
    } catch { throw new HTTPException(503, { message: "Global role assignment failed" }); }
  }

  /**
   * Lấy tổng hợp toàn bộ quyền hạn (Flattened Permissions) của một User
   */
  static async getUserPermissions(env: Bindings, userId: string): Promise<{ roles: string[]; permissions: string[] }> {
    try {
      await requireActiveIdentity(getSupabaseAdmin(env), userId);
      const access = await resolvePermissions(getSupabaseAdmin(env), userId, null);
      return { roles: access.roles, permissions: access.permissions };
    } catch { throw new HTTPException(503, { message: "Trusted permission resolution unavailable" }); }
  }

  /**
   * Kiểm tra quyền hạn trực tiếp (Deterministic Permission Evaluator):
   * - Hỗ trợ Super Admin wildcard: `*:*` hoặc `users:*`
   * - Hỗ trợ Scope ALL: `users:read:all` hoặc `users:read`
   * - Hỗ trợ Scope SELF: `users:read:self` chỉ khi `resourceOwnerId === currentUserId`
   */
  static checkPermission(
    userPermissions: string[],
    resource: string,
    action: string,
    resourceOwnerId?: string,
    currentUserId?: string,
  ): boolean {
    // 1. Wildcard tối cao
    if (userPermissions.includes("*:*") || userPermissions.includes(`${resource}:*`)) {
      return true;
    }

    // 2. Quyền trên toàn bộ dữ liệu (Scope: ALL)
    if (
      userPermissions.includes(`${resource}:${action}:all`) ||
      userPermissions.includes(`${resource}:${action}`)
    ) {
      return true;
    }

    // 3. Quyền trên dữ liệu của chính mình (Scope: SELF)
    if (userPermissions.includes(`${resource}:${action}:self`)) {
      if (resourceOwnerId && currentUserId && resourceOwnerId === currentUserId) {
        return true;
      }
    }

    return false;
  }
}

function assertWrite(result: { error: unknown }): void {
  if (result.error) throw new Error("Administrative database write failed");
}

async function assertGlobalRoles(db: ReturnType<typeof getSupabaseAdmin>, roleIds: string[]) {
  const ids = [...new Set(roleIds)];
  if (!ids.length) return;
  const { data, error } = await db.from("iam_roles").select("id,app_id").in("id", ids);
  if (error || !Array.isArray(data) || data.length !== ids.length || data.some(r => !ids.includes(r.id) || r.app_id !== null))
    throw new Error("Global role definition required");
}
