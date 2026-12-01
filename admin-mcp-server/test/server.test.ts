import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { FileAuditSink, ResilientAuditSink, redact, type AuditRecord, type AuditSink } from "../src/audit.js";
import { authenticate, loadPrincipals, sha256Hex } from "../src/auth.js";
import { can } from "../src/rbac.js";
import { createServer } from "../src/server.js";
import { AdminStore } from "../src/store.js";
import type { Role } from "../src/rbac.js";

function tmpLog(): string {
  return join(mkdtempSync(join(tmpdir(), "admin-mcp-")), "audit.jsonl");
}

async function connect(role: Role, opts: { audit?: AuditSink; store?: AdminStore } = {}) {
  const audit = opts.audit ?? new FileAuditSink(tmpLog());
  const store = opts.store ?? AdminStore.seeded();
  const server = createServer({ principal: { id: `test-${role}`, role }, store, audit });
  const [clientT, serverT] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "test", version: "0" });
  await Promise.all([server.connect(serverT), client.connect(clientT)]);
  const call = async (name: string, args: Record<string, unknown> = {}) => {
    const res = await client.callTool({ name, arguments: args });
    const text = (res.content as Array<{ text: string }>)[0]!.text;
    return { isError: res.isError === true, body: JSON.parse(text) };
  };
  return { client, call, audit, store };
}

describe("rbac", () => {
  it("roles are cumulative", () => {
    expect(can("viewer", "users:read")).toBe(true);
    expect(can("viewer", "users:write")).toBe(false);
    expect(can("operator", "users:write")).toBe(true);
    expect(can("operator", "roles:assign")).toBe(false);
    expect(can("admin", "audit:read")).toBe(true);
  });
});

describe("auth", () => {
  const dir = mkdtempSync(join(tmpdir(), "admin-mcp-"));
  const path = join(dir, "principals.json");
  writeFileSync(path, JSON.stringify([{ id: "p1", role: "operator", apiKeySha256: sha256Hex("secret-1") }]));

  it("resolves a known key and rejects unknown/missing keys", () => {
    const principals = loadPrincipals(path);
    expect(authenticate("secret-1", principals)).toEqual({ id: "p1", role: "operator" });
    expect(authenticate("wrong", principals)).toBeNull();
    expect(authenticate(undefined, principals)).toBeNull();
  });

  it("rejects malformed principal files", () => {
    writeFileSync(path, JSON.stringify([{ id: "p1", role: "root", apiKeySha256: "x" }]));
    expect(() => loadPrincipals(path)).toThrow(/invalid role/);
  });
});

describe("audit chain", () => {
  it("detects edited, deleted and reordered records", async () => {
    const path = tmpLog();
    const sink = new FileAuditSink(path);
    const { call } = await connect("admin", { audit: sink });
    await call("list_users");
    await call("whoami");
    await call("list_feature_flags");
    expect(await sink.verify()).toEqual({ ok: true, count: 3 });

    const lines = readFileSync(path, "utf8").trim().split("\n");

    const edited = JSON.parse(lines[1]!) as AuditRecord;
    edited.actorId = "someone-else";
    writeFileSync(path, [lines[0], JSON.stringify(edited), lines[2]].join("\n") + "\n");
    expect(await new FileAuditSink(path).verify()).toMatchObject({ ok: false, brokenAt: 2, reason: "content hash mismatch" });

    writeFileSync(path, [lines[0], lines[2]].join("\n") + "\n");
    expect(await new FileAuditSink(path).verify()).toMatchObject({ ok: false, brokenAt: 3 });

    writeFileSync(path, [lines[1], lines[0], lines[2]].join("\n") + "\n");
    expect((await new FileAuditSink(path).verify()).ok).toBe(false);
  });

  it("continues the chain across restarts", async () => {
    const path = tmpLog();
    await (await connect("viewer", { audit: new FileAuditSink(path) })).call("whoami");
    await (await connect("viewer", { audit: new FileAuditSink(path) })).call("whoami");
    expect(await new FileAuditSink(path).verify()).toEqual({ ok: true, count: 2 });
  });

  it("serializes concurrent writes into one unforked chain", async () => {
    const sink = new FileAuditSink(tmpLog());
    const { call } = await connect("viewer", { audit: sink });
    await Promise.all(Array.from({ length: 25 }, () => call("whoami")));
    expect(await sink.verify()).toEqual({ ok: true, count: 25 });
  });

  it("redacts secret-looking fields and truncates long strings", () => {
    const out = redact({ password: "hunter2", nested: { apiKey: "k", note: "x".repeat(600) } }) as any;
    expect(out.password).toBe("[REDACTED]");
    expect(out.nested.apiKey).toBe("[REDACTED]");
    expect(out.nested.note.length).toBeLessThan(600);
  });

  it("falls back to the local file when the remote sink is down", async () => {
    const fallback = new FileAuditSink(tmpLog());
    const down: AuditSink = {
      name: "http",
      record: () => Promise.reject(new Error("ECONNREFUSED")),
      query: () => Promise.reject(new Error("ECONNREFUSED")),
      verify: () => Promise.reject(new Error("ECONNREFUSED")),
    };
    const sink = new ResilientAuditSink(down, fallback, () => {});
    const { call } = await connect("operator", { audit: sink });
    await call("suspend_user", { userId: "usr_0003", reason: "testing fallback" });
    const [rec] = await fallback.query({});
    expect(rec).toMatchObject({ tool: "suspend_user", outcome: "success", actorId: "test-operator" });
  });
});

describe("tools", () => {
  it("lists every tool with its required permission", async () => {
    const { client } = await connect("viewer");
    const { tools } = await client.listTools();
    expect(tools.map((t) => t.name).sort()).toEqual(
      [
        "create_user", "delete_user", "get_user", "list_feature_flags", "list_users", "query_audit_log",
        "reactivate_user", "set_feature_flag", "set_user_role", "suspend_user", "verify_audit_log", "whoami",
      ].sort(),
    );
    expect(tools.find((t) => t.name === "delete_user")!.description).toMatch(/Requires permission: users:delete/);
    expect(tools.find((t) => t.name === "delete_user")!.annotations?.destructiveHint).toBe(true);
  });

  it("denies a viewer write and audits the denial", async () => {
    const { call, audit, store } = await connect("viewer");
    const res = await call("suspend_user", { userId: "usr_0002", reason: "should not work" });
    expect(res).toEqual({ isError: true, body: { error: "permission_denied", message: "role 'viewer' lacks permission 'users:write'" } });
    expect(store.getUser("usr_0002").status).toBe("active");
    const [rec] = await audit.query({});
    expect(rec).toMatchObject({ tool: "suspend_user", decision: "denied", outcome: "denied", actorRole: "viewer" });
  });

  it("lets an operator suspend and reactivate, recording the reason", async () => {
    const { call, audit } = await connect("operator");
    const s = await call("suspend_user", { userId: "usr_0003", reason: "suspicious logins" });
    expect(s.body).toMatchObject({ status: "suspended", suspendedReason: "suspicious logins" });
    const r = await call("reactivate_user", { userId: "usr_0003", reason: "verified with user" });
    expect(r.body.status).toBe("active");
    const recs = await audit.query({ tool: "suspend_user" });
    expect(recs[0]!.args).toEqual({ userId: "usr_0003", reason: "suspicious logins" });
  });

  it("stops an operator from creating an admin", async () => {
    const { call } = await connect("operator");
    const res = await call("create_user", { email: "eve@example.com", name: "Eve", role: "admin" });
    expect(res.body.error).toBe("rejected");
    expect((await call("create_user", { email: "eve@example.com", name: "Eve" })).body.role).toBe("viewer");
  });

  it("rejects invalid input before the handler runs", async () => {
    const { client } = await connect("operator");
    const res = await client.callTool({ name: "suspend_user", arguments: { userId: "usr_0003", reason: "no" } });
    expect(res.isError).toBe(true);
  });

  it("protects the last active admin", async () => {
    const { call } = await connect("admin");
    expect((await call("set_user_role", { userId: "usr_0001", role: "viewer", reason: "demotion test" })).body).toMatchObject({
      error: "rejected",
      message: "refusing to demote the last active admin",
    });
    await call("set_user_role", { userId: "usr_0002", role: "admin", reason: "promote backup admin" });
    expect((await call("set_user_role", { userId: "usr_0001", role: "viewer", reason: "demotion test" })).isError).toBe(false);
  });

  it("requires confirmEmail to match before deleting", async () => {
    const { call, store } = await connect("admin");
    const wrong = await call("delete_user", { userId: "usr_0004", confirmEmail: "nope@example.com", reason: "account closure" });
    expect(wrong.body.error).toBe("rejected");
    expect(store.getUser("usr_0004")).toBeDefined();
    const ok = await call("delete_user", { userId: "usr_0004", confirmEmail: "MALLORY@example.com", reason: "account closure" });
    expect(ok.body.deleted.id).toBe("usr_0004");
    expect((await call("get_user", { userId: "usr_0004" })).body.error).toBe("not_found");
  });

  it("only admins can read and verify the audit log", async () => {
    const audit = new FileAuditSink(tmpLog());
    const op = await connect("operator", { audit });
    expect((await op.call("query_audit_log")).body.error).toBe("permission_denied");
    const admin = await connect("admin", { audit });
    const q = await admin.call("query_audit_log", { outcome: "denied" });
    expect(q.body.count).toBe(1);
    expect((await admin.call("verify_audit_log")).body).toMatchObject({ ok: true, count: 2 });
  });

  it("toggles a feature flag and records who did it", async () => {
    const { call } = await connect("operator");
    const res = await call("set_feature_flag", { key: "maintenance-mode", enabled: true, reason: "db migration window" });
    expect(res.body).toMatchObject({ before: false, flag: { enabled: true, updatedBy: "test-operator" } });
  });
});
