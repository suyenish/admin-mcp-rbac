/**
 * Admin tools.
 *
 * Each tool declares the permission it needs. `registerTools` wraps every
 * handler in the same guard: check permission → run → write one audit record,
 * whatever the result. Handlers never see a call they are not allowed to make,
 * and no code path returns without auditing.
 */
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CallToolResult, ToolAnnotations } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import { newEventId, redact, type AuditSink, type Outcome } from "./audit.js";
import type { Principal } from "./auth.js";
import { can, permissionsOf, ROLES, type Permission } from "./rbac.js";
import { AdminStore, ConflictError, NotFoundError } from "./store.js";

export interface ToolContext {
  principal: Principal;
  store: AdminStore;
  audit: AuditSink;
}

type Shape = z.ZodRawShape;

interface ToolDef<S extends Shape> {
  name: string;
  title: string;
  description: string;
  /** null = any authenticated principal */
  permission: Permission | null;
  inputSchema: S;
  annotations: ToolAnnotations;
  handler: (args: z.infer<z.ZodObject<S>>, ctx: ToolContext) => Promise<unknown> | unknown;
}

function defineTool<S extends Shape>(def: ToolDef<S>): ToolDef<S> {
  return def;
}

/** Business-rule violation the caller can fix (shown to the model, audited as an error). */
class RuleError extends Error {}

function assertNotLastAdmin(store: AdminStore, userId: string, action: string): void {
  const user = store.getUser(userId);
  if (user.role !== "admin" || user.status !== "active") return;
  const activeAdmins = store.listUsers({ role: "admin", status: "active" });
  if (activeAdmins.length <= 1) throw new RuleError(`refusing to ${action} the last active admin`);
}

const userId = z.string().min(1).describe("User id, e.g. usr_0002");
const reason = z.string().trim().min(5).max(500).describe("Why this change is being made (recorded in the audit log)");

export const TOOLS = [
  defineTool({
    name: "whoami",
    title: "Who am I",
    description: "Show the caller's identity, role and the permissions that role grants.",
    permission: null,
    inputSchema: {},
    annotations: { readOnlyHint: true, openWorldHint: false },
    handler: (_args, { principal }) => ({ ...principal, permissions: permissionsOf(principal.role) }),
  }),

  defineTool({
    name: "list_users",
    title: "List users",
    description: "List users, optionally filtered by status, role or a search string matched against email and name.",
    permission: "users:read",
    inputSchema: {
      status: z.enum(["active", "suspended"]).optional(),
      role: z.enum(ROLES).optional(),
      search: z.string().max(100).optional(),
    },
    annotations: { readOnlyHint: true, openWorldHint: false },
    handler: (args, { store }) => {
      const users = store.listUsers(args);
      return { count: users.length, users };
    },
  }),

  defineTool({
    name: "get_user",
    title: "Get user",
    description: "Fetch one user by id.",
    permission: "users:read",
    inputSchema: { userId },
    annotations: { readOnlyHint: true, openWorldHint: false },
    handler: ({ userId }, { store }) => store.getUser(userId),
  }),

  defineTool({
    name: "create_user",
    title: "Create user",
    description: "Create a new active user. Operators may only create viewers and operators; creating an admin needs roles:assign.",
    permission: "users:write",
    inputSchema: {
      email: z.string().email(),
      name: z.string().trim().min(1).max(200),
      role: z.enum(ROLES).default("viewer"),
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    handler: (args, { store, principal }) => {
      if (args.role === "admin" && !can(principal.role, "roles:assign")) {
        throw new RuleError("creating an admin requires the roles:assign permission");
      }
      return store.createUser(args);
    },
  }),

  defineTool({
    name: "suspend_user",
    title: "Suspend user",
    description: "Suspend an active user. A reason is required and recorded in the audit log.",
    permission: "users:write",
    inputSchema: { userId, reason },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
    handler: ({ userId, reason }, { store }) => {
      assertNotLastAdmin(store, userId, "suspend");
      return store.setStatus(userId, "suspended", reason);
    },
  }),

  defineTool({
    name: "reactivate_user",
    title: "Reactivate user",
    description: "Reactivate a suspended user.",
    permission: "users:write",
    inputSchema: { userId, reason },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    handler: ({ userId }, { store }) => store.setStatus(userId, "active"),
  }),

  defineTool({
    name: "set_user_role",
    title: "Change user role",
    description: "Change a user's role. Refuses to demote the last active admin.",
    permission: "roles:assign",
    inputSchema: { userId, role: z.enum(ROLES), reason },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
    handler: ({ userId, role }, { store }) => {
      if (role !== "admin") assertNotLastAdmin(store, userId, "demote");
      return store.setRole(userId, role);
    },
  }),

  defineTool({
    name: "delete_user",
    title: "Delete user",
    description:
      "Permanently delete a user. Irreversible. To confirm, `confirmEmail` must exactly match the user's email " +
      "(fetch it with get_user first). Prefer suspend_user unless deletion is explicitly required.",
    permission: "users:delete",
    inputSchema: {
      userId,
      confirmEmail: z.string().describe("Must equal the user's email address"),
      reason,
    },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false },
    handler: ({ userId, confirmEmail }, { store }) => {
      const user = store.getUser(userId);
      if (confirmEmail.toLowerCase() !== user.email) {
        throw new RuleError("confirmEmail does not match the user's email; nothing was deleted");
      }
      assertNotLastAdmin(store, userId, "delete");
      return { deleted: store.deleteUser(userId) };
    },
  }),

  defineTool({
    name: "list_feature_flags",
    title: "List feature flags",
    description: "List all feature flags and their current state.",
    permission: "flags:read",
    inputSchema: {},
    annotations: { readOnlyHint: true, openWorldHint: false },
    handler: (_args, { store }) => ({ flags: store.listFlags() }),
  }),

  defineTool({
    name: "set_feature_flag",
    title: "Set feature flag",
    description: "Enable or disable an existing feature flag.",
    permission: "flags:write",
    inputSchema: { key: z.string().min(1).max(100), enabled: z.boolean(), reason },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    handler: ({ key, enabled }, { store, principal }) => store.setFlag(key, enabled, principal.id),
  }),

  defineTool({
    name: "query_audit_log",
    title: "Query audit log",
    description: "Read recent audit records, newest first. Filter by actor, tool or outcome.",
    permission: "audit:read",
    inputSchema: {
      actorId: z.string().optional(),
      tool: z.string().optional(),
      outcome: z.enum(["success", "error", "denied"]).optional(),
      limit: z.number().int().min(1).max(500).default(20),
    },
    annotations: { readOnlyHint: true, openWorldHint: false },
    handler: async (args, { audit }) => {
      const records = await audit.query(args);
      return { sink: audit.name, count: records.length, records };
    },
  }),

  defineTool({
    name: "verify_audit_log",
    title: "Verify audit log integrity",
    description: "Recompute the audit hash chain and report whether any record was altered, removed or reordered.",
    permission: "audit:read",
    inputSchema: {},
    annotations: { readOnlyHint: true, openWorldHint: false },
    handler: async (_args, { audit }) => ({ sink: audit.name, ...(await audit.verify()) }),
  }),
];

function textResult(payload: unknown, isError = false): CallToolResult {
  return { content: [{ type: "text", text: JSON.stringify(payload, null, 2) }], isError };
}

function describe(def: ToolDef<Shape>): string {
  return def.permission ? `${def.description}\n\nRequires permission: ${def.permission}.` : def.description;
}

export function registerTools(server: McpServer, ctx: ToolContext): void {
  for (const def of TOOLS as ToolDef<Shape>[]) {
    server.registerTool(
      def.name,
      { title: def.title, description: describe(def), inputSchema: def.inputSchema, annotations: def.annotations },
      async (args: Record<string, unknown>) => runGuarded(def, args, ctx),
    );
  }
}

/** Exported for tests: the permission check + audit wrapper around a handler. */
export async function runGuarded(def: ToolDef<Shape>, args: Record<string, unknown>, ctx: ToolContext): Promise<CallToolResult> {
  const started = performance.now();
  const allowed = def.permission === null || can(ctx.principal.role, def.permission);

  let outcome: Outcome;
  let result: CallToolResult;
  let error: string | undefined;

  if (!allowed) {
    outcome = "denied";
    error = `role '${ctx.principal.role}' lacks permission '${def.permission}'`;
    result = textResult({ error: "permission_denied", message: error }, true);
  } else {
    try {
      const value = await def.handler(args as never, ctx);
      outcome = "success";
      result = textResult(value);
    } catch (err) {
      outcome = "error";
      error = (err as Error).message;
      const code =
        err instanceof NotFoundError ? "not_found" : err instanceof ConflictError ? "conflict" : err instanceof RuleError ? "rejected" : "internal_error";
      // Don't leak internals to the model for unexpected errors; the audit log keeps the detail.
      const message = code === "internal_error" ? "internal error; see audit log" : error;
      result = textResult({ error: code, message }, true);
    }
  }

  try {
    await ctx.audit.record({
      id: newEventId(),
      timestamp: new Date().toISOString(),
      actorId: ctx.principal.id,
      actorRole: ctx.principal.role,
      tool: def.name,
      permission: def.permission ?? "none",
      decision: allowed ? "allowed" : "denied",
      outcome,
      args: redact(args) as Record<string, unknown>,
      error,
      durationMs: Math.round(performance.now() - started),
    });
  } catch (err) {
    // Both sinks failed. The action already happened, so surface it loudly rather than pretend otherwise.
    console.error(`[audit] FAILED to record ${def.name} by ${ctx.principal.id}: ${(err as Error).message}`);
  }

  return result;
}
