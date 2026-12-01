#!/usr/bin/env node
/**
 * Entry point: authenticate the caller, pick the audit sink, serve MCP over stdio.
 *
 * Environment:
 *   ADMIN_MCP_API_KEY     (required) the caller's API key
 *   ADMIN_MCP_PRINCIPALS  path to principals JSON          (default: config/principals.json)
 *   AUDIT_LOG_PATH        local JSONL audit log            (default: data/audit.jsonl)
 *   AUDIT_SERVICE_URL     Kotlin audit-service base URL    (optional; enables remote audit)
 *   AUDIT_SERVICE_TOKEN   bearer token for audit-service   (required with AUDIT_SERVICE_URL)
 */
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { resolve } from "node:path";
import { FileAuditSink, HttpAuditSink, ResilientAuditSink, type AuditSink } from "./audit.js";
import { authenticate, loadPrincipals } from "./auth.js";
import { createServer } from "./server.js";
import { AdminStore } from "./store.js";

function fail(message: string): never {
  // stdout is the MCP channel; diagnostics go to stderr only.
  console.error(`[admin-mcp-server] ${message}`);
  process.exit(1);
}

async function main(): Promise<void> {
  const env = process.env;
  const principalsPath = resolve(env.ADMIN_MCP_PRINCIPALS ?? "config/principals.json");

  let principal;
  try {
    principal = authenticate(env.ADMIN_MCP_API_KEY, loadPrincipals(principalsPath));
  } catch (err) {
    fail(`could not load principals: ${(err as Error).message}`);
  }
  if (!principal) fail("authentication failed: ADMIN_MCP_API_KEY is missing or unknown");

  const fileSink = new FileAuditSink(resolve(env.AUDIT_LOG_PATH ?? "data/audit.jsonl"));
  let audit: AuditSink = fileSink;
  if (env.AUDIT_SERVICE_URL) {
    if (!env.AUDIT_SERVICE_TOKEN) fail("AUDIT_SERVICE_URL is set but AUDIT_SERVICE_TOKEN is not");
    audit = new ResilientAuditSink(new HttpAuditSink(env.AUDIT_SERVICE_URL, env.AUDIT_SERVICE_TOKEN), fileSink);
  }

  const server = createServer({ principal, store: AdminStore.seeded(), audit });
  await server.connect(new StdioServerTransport());
  console.error(`[admin-mcp-server] ready: principal=${principal.id} role=${principal.role} audit=${audit.name}`);
}

main().catch((err) => fail((err as Error).stack ?? String(err)));
