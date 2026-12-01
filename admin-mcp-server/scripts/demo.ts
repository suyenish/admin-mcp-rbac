/**
 * End-to-end demo: launches the built MCP server over stdio as three different
 * principals (exactly as Claude Desktop / Claude Code would) and exercises RBAC.
 * If AUDIT_SERVICE_URL is set, it also re-verifies the Kotlin service's chain
 * with the TypeScript verifier, proving both sides hash identically.
 *
 *   npm run build && npx tsx scripts/demo.ts
 */
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { verifyChain, type AuditRecord } from "../src/audit.js";

const KEYS = { viewer: "demo-viewer-key", operator: "demo-operator-key", admin: "demo-admin-key" } as const;

async function as(role: keyof typeof KEYS) {
  const transport = new StdioClientTransport({
    command: "node",
    args: ["dist/index.js"],
    env: {
      ...(process.env as Record<string, string>),
      ADMIN_MCP_API_KEY: KEYS[role],
      ADMIN_MCP_PRINCIPALS: process.env.ADMIN_MCP_PRINCIPALS ?? "config/principals.example.json",
    },
    stderr: "pipe",
  });
  const client = new Client({ name: "demo", version: "0" });
  await client.connect(transport);
  const call = async (name: string, args: Record<string, unknown> = {}) => {
    const res = await client.callTool({ name, arguments: args });
    const body = JSON.parse((res.content as Array<{ text: string }>)[0]!.text);
    const tag = res.isError ? "✗" : "✓";
    console.log(`  ${tag} [${role}] ${name}`, res.isError ? body : "");
    return { isError: res.isError === true, body };
  };
  return { call, close: () => client.close() };
}

let failures = 0;
const expect = (cond: boolean, msg: string) => { if (!cond) { failures++; console.log(`  !! FAIL: ${msg}`); } };

const viewer = await as("viewer");
expect((await viewer.call("list_users")).body.count === 4, "viewer can list users");
expect((await viewer.call("suspend_user", { userId: "usr_0002", reason: "viewer tries to write" })).body.error === "permission_denied", "viewer write denied");
await viewer.close();

const operator = await as("operator");
expect(!(await operator.call("set_feature_flag", { key: "maintenance-mode", enabled: true, reason: "db migration window" })).isError, "operator toggles flag");
expect((await operator.call("set_user_role", { userId: "usr_0003", role: "admin", reason: "self-promote attempt" })).body.error === "permission_denied", "operator cannot assign roles");
await operator.close();

const admin = await as("admin");
const log = await admin.call("query_audit_log", { limit: 10 });
console.log(`\n  audit sink: ${log.body.sink}; newest records:`);
for (const r of log.body.records as AuditRecord[]) {
  console.log(`    #${r.seq} ${r.actorId.padEnd(15)} ${r.tool.padEnd(17)} ${r.outcome.padEnd(7)} ${r.hash.slice(0, 12)}…`);
}
const verified = await admin.call("verify_audit_log");
expect(verified.body.ok === true, "chain verifies on the sink");
await admin.close();

if (process.env.AUDIT_SERVICE_URL) {
  const res = await fetch(new URL("/api/audit/events?limit=500", process.env.AUDIT_SERVICE_URL), {
    headers: { authorization: `Bearer ${process.env.AUDIT_SERVICE_TOKEN}` },
  });
  const records = ((await res.json()) as AuditRecord[]).reverse();
  const crossCheck = verifyChain(records);
  console.log(`\n  TypeScript re-verification of the Kotlin chain: ${JSON.stringify(crossCheck)}`);
  expect(crossCheck.ok, "TS verifier accepts Kotlin chain");
}

console.log(failures ? `\n${failures} check(s) failed` : "\nall checks passed");
process.exit(failures ? 1 : 0);
