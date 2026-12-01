# Admin MCP server: RBAC and a tamper-evident audit log

An MCP server in TypeScript that lets an AI agent such as Claude run admin
operations (users, roles, feature flags). Every call goes through role-based
permissions and is written to a hash-chained audit log. You can keep the audit
log in a local file, or send it to a small Kotlin + Spring Boot service.

```
 Claude / any MCP client
        │  stdio (JSON-RPC)          ADMIN_MCP_API_KEY → principal (id, role)
        ▼
 ┌──────────────────────────┐
 │ admin-mcp-server  (TS)   │  guard: permission check → handler → audit record
 │  12 tools, 3 roles       │
 └──────────┬───────────────┘
            │ AuditSink
   ┌────────┴─────────┐
   ▼                  ▼
 local JSONL      audit-service (Kotlin, Spring Boot 4, H2)
 (default and     POST/GET /api/audit/events, GET /api/audit/verify
  fallback)       owns the hash chain when it is enabled
```

| Folder | Stack | Tests |
|---|---|---|
| [admin-mcp-server/](admin-mcp-server) | TypeScript, `@modelcontextprotocol/sdk` 1.32, zod 4, vitest | 17 |
| [audit-service/](audit-service) | Kotlin 2.4, Spring Boot 4.2, JdbcClient + H2, Gradle 9.9 | 9 |

## Roles and tools

| Tool | Permission | viewer | operator | admin |
|---|---|:-:|:-:|:-:|
| `whoami` | none | ✓ | ✓ | ✓ |
| `list_users`, `get_user` | `users:read` | ✓ | ✓ | ✓ |
| `list_feature_flags` | `flags:read` | ✓ | ✓ | ✓ |
| `create_user`, `suspend_user`, `reactivate_user` | `users:write` | | ✓ | ✓ |
| `set_feature_flag` | `flags:write` | | ✓ | ✓ |
| `set_user_role` | `roles:assign` | | | ✓ |
| `delete_user` | `users:delete` | | | ✓ |
| `query_audit_log`, `verify_audit_log` | `audit:read` | | | ✓ |

The policy lives in [rbac.ts](admin-mcp-server/src/rbac.ts). Each tool declares
one permission in [tools.ts](admin-mcp-server/src/tools.ts), and one wrapper,
`runGuarded`, enforces it. No code path skips the permission check or the audit
record.

Guardrails for an AI caller:
- Mutating tools need a `reason`, and it is recorded in the audit log.
- `delete_user` needs `confirmEmail` to match the user's email. Its description tells the model to prefer `suspend_user`.
- The last active admin cannot be suspended, demoted or deleted.
- Operators cannot create admins.
- Tools carry MCP annotations (`readOnlyHint`, `destructiveHint`), so clients can ask the user to confirm destructive calls.
- Denied calls return `permission_denied` and are also audited.
- Unexpected errors return a generic message to the model; the details go only to the audit log.

## Audit log

- One record per tool call: actor, role, tool, permission, decision, outcome, redacted args, error and duration.
- Args under keys that look sensitive (`password`, `token`, `apiKey`, …) are redacted. Long strings are truncated.
- Hash chain: `hash = sha256(prevHash + "\n" + seq + "\n" + canonicalJson(event))`. Editing, deleting or reordering a record breaks verification from that record on. `verify_audit_log` reports the first record that fails.
- TypeScript and Kotlin produce identical canonical JSON. A shared test vector checks this, and the e2e demo has the TS verifier re-check the chain the Kotlin service built.
- If the Kotlin service is down, records go to the local JSONL file, so an outage does not lose audit records.
- The Kotlin service makes appends idempotent by event id: a retry returns the original record, and the same id with different content gets 409. A lock serializes appends, and the `seq` primary key prevents the chain from forking.

Limitation: a hash chain catches tampering *within* the log. Someone who can
rewrite the whole file can rebuild the chain. For stronger guarantees, anchor
the latest hash somewhere else from time to time (a WORM bucket, or a signed
checkpoint).

## Run it

```bash
cd admin-mcp-server && npm install && npm run build && npm test
```

```bash
cd audit-service && ./gradlew test
```

Run the demo as three principals over real stdio, with the local file sink:

```bash
cd admin-mcp-server && npx tsx scripts/demo.ts
```

Run the same demo with the Kotlin service as the sink. Start the service in one terminal:

```bash
cd audit-service && AUDIT_SERVICE_TOKEN=change-me-0123456789 ./gradlew bootRun
```

Then run the demo in another terminal:

```bash
cd admin-mcp-server && AUDIT_SERVICE_URL=http://localhost:8085 AUDIT_SERVICE_TOKEN=change-me-0123456789 npx tsx scripts/demo.ts
```

### Connect it to Claude Code

```bash
cp admin-mcp-server/config/principals.example.json admin-mcp-server/config/principals.json
```

```bash
claude mcp add admin -e ADMIN_MCP_API_KEY=demo-operator-key -e ADMIN_MCP_PRINCIPALS=$PWD/admin-mcp-server/config/principals.json -e AUDIT_LOG_PATH=$PWD/admin-mcp-server/data/audit.jsonl -- node $PWD/admin-mcp-server/dist/index.js
```

The demo keys (`demo-viewer-key`, `demo-operator-key`, `demo-admin-key`) are
only for local use. To make a real key, run `npm run hash-key`: it prints a
random key and its SHA-256. Only the hash goes in `principals.json`.

### Configuration

| Variable | Used by | Default |
|---|---|---|
| `ADMIN_MCP_API_KEY` | MCP server | required; the server refuses to start without a known key |
| `ADMIN_MCP_PRINCIPALS` | MCP server | `config/principals.json` |
| `AUDIT_LOG_PATH` | MCP server | `data/audit.jsonl` |
| `AUDIT_SERVICE_URL` / `AUDIT_SERVICE_TOKEN` | MCP server | unset, so it uses the file sink only |
| `AUDIT_SERVICE_TOKEN` | audit-service | required, at least 16 chars |
| `PORT`, `AUDIT_DB_URL` | audit-service | `8085`, H2 file in `./data` |

## What's simplified

- Users and flags live in memory (`AdminStore`) and are reset on restart. To use a real database or admin API, replace that one class.
- Identity comes from a per-launch API key, which suits stdio. For a shared HTTP deployment, use the SDK's Streamable HTTP transport with OAuth, and map token claims to roles in the same place.
- The audit service uses a single shared bearer token. In production, give writers and readers separate credentials, or use mTLS.
