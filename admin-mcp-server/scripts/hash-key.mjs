// Usage: npm run hash-key -- <api-key>   → prints the SHA-256 to put in principals.json
// With no argument, generates a random key and prints both.
import { createHash, randomBytes } from "node:crypto";
const key = process.argv[2] ?? `amk_${randomBytes(24).toString("base64url")}`;
const hash = createHash("sha256").update(key, "utf8").digest("hex");
console.log(JSON.stringify(process.argv[2] ? { apiKeySha256: hash } : { apiKey: key, apiKeySha256: hash }, null, 2));
