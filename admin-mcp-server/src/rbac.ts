/**
 * Role-based access control.
 *
 * Tools declare the single permission they need; roles are sets of permissions.
 * Roles are cumulative (operator ⊃ viewer, admin ⊃ operator), but they are
 * spelled out explicitly so the policy can be read in one place.
 */

export const PERMISSIONS = [
  "users:read",
  "users:write",
  "users:delete",
  "roles:assign",
  "flags:read",
  "flags:write",
  "audit:read",
] as const;

export type Permission = (typeof PERMISSIONS)[number];

export const ROLES = ["viewer", "operator", "admin"] as const;
export type Role = (typeof ROLES)[number];

const VIEWER: Permission[] = ["users:read", "flags:read"];
const OPERATOR: Permission[] = [...VIEWER, "users:write", "flags:write"];
const ADMIN: Permission[] = [...OPERATOR, "users:delete", "roles:assign", "audit:read"];

export const ROLE_PERMISSIONS: Readonly<Record<Role, ReadonlySet<Permission>>> = {
  viewer: new Set(VIEWER),
  operator: new Set(OPERATOR),
  admin: new Set(ADMIN),
};

export function isRole(value: unknown): value is Role {
  return typeof value === "string" && (ROLES as readonly string[]).includes(value);
}

export function can(role: Role, permission: Permission): boolean {
  return ROLE_PERMISSIONS[role].has(permission);
}

export function permissionsOf(role: Role): Permission[] {
  return [...ROLE_PERMISSIONS[role]];
}
