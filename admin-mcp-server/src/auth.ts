/**
 * Caller identity.
 *
 * MCP over stdio has no transport-level auth, so the client passes an API key
 * through the environment (ADMIN_MCP_API_KEY) when it launches the server.
 * The key is hashed and looked up in a principals file that only stores
 * SHA-256 hashes, never plaintext keys.
 */
import { createHash, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import { isRole, type Role } from "./rbac.js";

export interface Principal {
  id: string;
  role: Role;
}

interface PrincipalRecord extends Principal {
  apiKeySha256: string;
}

export function sha256Hex(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

export function loadPrincipals(path: string): PrincipalRecord[] {
  const raw = JSON.parse(readFileSync(path, "utf8")) as unknown;
  if (!Array.isArray(raw)) throw new Error(`${path}: expected a JSON array of principals`);
  return raw.map((entry, i) => {
    const e = entry as Partial<PrincipalRecord>;
    if (typeof e.id !== "string" || !e.id) throw new Error(`${path}[${i}]: missing id`);
    if (!isRole(e.role)) throw new Error(`${path}[${i}]: invalid role ${JSON.stringify(e.role)}`);
    if (typeof e.apiKeySha256 !== "string" || !/^[0-9a-f]{64}$/.test(e.apiKeySha256)) {
      throw new Error(`${path}[${i}]: apiKeySha256 must be a 64-char lowercase hex SHA-256`);
    }
    return { id: e.id, role: e.role, apiKeySha256: e.apiKeySha256 };
  });
}

/** Returns the principal owning `apiKey`, or null. Constant-time per comparison. */
export function authenticate(apiKey: string | undefined, principals: PrincipalRecord[]): Principal | null {
  if (!apiKey) return null;
  const presented = Buffer.from(sha256Hex(apiKey), "hex");
  let match: PrincipalRecord | null = null;
  for (const p of principals) {
    // Check every record so timing does not reveal the position of a match.
    if (timingSafeEqual(presented, Buffer.from(p.apiKeySha256, "hex")) && !match) match = p;
  }
  return match ? { id: match.id, role: match.role } : null;
}
