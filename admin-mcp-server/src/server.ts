import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { registerTools, type ToolContext } from "./tools.js";

export const SERVER_NAME = "admin-mcp-server";
export const SERVER_VERSION = "1.0.0";

export function createServer(ctx: ToolContext): McpServer {
  const server = new McpServer(
    { name: SERVER_NAME, version: SERVER_VERSION },
    {
      instructions:
        `You are connected as '${ctx.principal.id}' with role '${ctx.principal.role}'. ` +
        "Every tool call is recorded in an audit log, including denied ones. " +
        "Call whoami to see your permissions. Prefer suspend_user over delete_user, and always give a specific reason.",
    },
  );
  registerTools(server, ctx);
  return server;
}
