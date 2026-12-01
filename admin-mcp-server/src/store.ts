/**
 * The admin domain: users and feature flags.
 *
 * Kept in memory behind a small interface so a real database or an internal
 * admin API can be dropped in without touching the tools or RBAC layers.
 */
import { randomUUID } from "node:crypto";
import type { Role } from "./rbac.js";

export type UserStatus = "active" | "suspended";

export interface User {
  id: string;
  email: string;
  name: string;
  role: Role;
  status: UserStatus;
  createdAt: string;
  suspendedReason?: string;
}

export interface FeatureFlag {
  key: string;
  enabled: boolean;
  description: string;
  updatedAt: string;
  updatedBy: string;
}

export class NotFoundError extends Error {}
export class ConflictError extends Error {}

export class AdminStore {
  private readonly users = new Map<string, User>();
  private readonly flags = new Map<string, FeatureFlag>();

  listUsers(filter: { status?: UserStatus; role?: Role; search?: string } = {}): User[] {
    const search = filter.search?.toLowerCase();
    return [...this.users.values()]
      .filter((u) => (filter.status ? u.status === filter.status : true))
      .filter((u) => (filter.role ? u.role === filter.role : true))
      .filter((u) => (search ? u.email.toLowerCase().includes(search) || u.name.toLowerCase().includes(search) : true))
      .sort((a, b) => a.email.localeCompare(b.email));
  }

  getUser(id: string): User {
    const u = this.users.get(id);
    if (!u) throw new NotFoundError(`user ${id} not found`);
    return u;
  }

  createUser(input: { email: string; name: string; role: Role }): User {
    const email = input.email.toLowerCase();
    if ([...this.users.values()].some((u) => u.email === email)) {
      throw new ConflictError(`a user with email ${email} already exists`);
    }
    const user: User = {
      id: `usr_${randomUUID().slice(0, 8)}`,
      email,
      name: input.name,
      role: input.role,
      status: "active",
      createdAt: new Date().toISOString(),
    };
    this.users.set(user.id, user);
    return user;
  }

  setStatus(id: string, status: UserStatus, reason?: string): User {
    const user = this.getUser(id);
    if (user.status === status) throw new ConflictError(`user ${id} is already ${status}`);
    const updated: User = { ...user, status, suspendedReason: status === "suspended" ? reason : undefined };
    this.users.set(id, updated);
    return updated;
  }

  setRole(id: string, role: Role): { before: Role; user: User } {
    const user = this.getUser(id);
    const updated: User = { ...user, role };
    this.users.set(id, updated);
    return { before: user.role, user: updated };
  }

  deleteUser(id: string): User {
    const user = this.getUser(id);
    this.users.delete(id);
    return user;
  }

  listFlags(): FeatureFlag[] {
    return [...this.flags.values()].sort((a, b) => a.key.localeCompare(b.key));
  }

  setFlag(key: string, enabled: boolean, actor: string): { before: boolean; flag: FeatureFlag } {
    const flag = this.flags.get(key);
    if (!flag) throw new NotFoundError(`feature flag ${key} not found`);
    const updated: FeatureFlag = { ...flag, enabled, updatedAt: new Date().toISOString(), updatedBy: actor };
    this.flags.set(key, updated);
    return { before: flag.enabled, flag: updated };
  }

  /** Demo data so the server is useful the moment it starts. */
  static seeded(): AdminStore {
    const s = new AdminStore();
    const now = new Date().toISOString();
    const seedUsers: Array<Omit<User, "createdAt">> = [
      { id: "usr_0001", email: "ada@example.com", name: "Ada Lovelace", role: "admin", status: "active" },
      { id: "usr_0002", email: "grace@example.com", name: "Grace Hopper", role: "operator", status: "active" },
      { id: "usr_0003", email: "alan@example.com", name: "Alan Turing", role: "viewer", status: "active" },
      { id: "usr_0004", email: "mallory@example.com", name: "Mallory Example", role: "viewer", status: "suspended", suspendedReason: "chargeback fraud" },
    ];
    for (const u of seedUsers) s.users.set(u.id, { ...u, createdAt: now });
    for (const [key, enabled, description] of [
      ["new-billing-page", false, "Serve the redesigned billing page"],
      ["maintenance-mode", false, "Show a maintenance banner and block writes"],
      ["beta-search", true, "Use the vector search backend"],
    ] as const) {
      s.flags.set(key, { key, enabled, description, updatedAt: now, updatedBy: "seed" });
    }
    return s;
  }
}
