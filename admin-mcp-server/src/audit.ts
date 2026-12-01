/**
 * Audit log.
 *
 * Every tool call — allowed or denied, successful or failed — produces exactly
 * one audit record. Records form a hash chain: each record's hash covers its
 * own content plus the previous record's hash, so editing, deleting or
 * reordering any line breaks verification from that point on.
 *
 * Two sinks are provided:
 *  - FileAuditSink:  append-only JSONL on local disk (default).
 *  - HttpAuditSink:  ships records to the Kotlin audit-service, which owns the chain.
 * ResilientAuditSink combines them: remote first, local file if the remote is down,
 * so an outage never silently drops audit records.
 */
import { createHash, randomUUID } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname } from "node:path";
import type { Role } from "./rbac.js";

export type Decision = "allowed" | "denied";
export type Outcome = "success" | "error" | "denied";

export interface AuditEvent {
  id: string;
  timestamp: string;
  actorId: string;
  actorRole: Role;
  tool: string;
  permission: string;
  decision: Decision;
  outcome: Outcome;
  args: Record<string, unknown>;
  error?: string;
  durationMs: number;
}

export interface AuditRecord extends AuditEvent {
  seq: number;
  prevHash: string;
  hash: string;
}

export interface AuditQuery {
  actorId?: string;
  tool?: string;
  outcome?: Outcome;
  limit?: number;
}

export interface VerifyResult {
  ok: boolean;
  count: number;
  /** seq of the first record that fails verification, if any */
  brokenAt?: number;
  reason?: string;
}

export interface AuditSink {
  readonly name: string;
  record(event: AuditEvent): Promise<AuditRecord>;
  query(q: AuditQuery): Promise<AuditRecord[]>;
  verify(): Promise<VerifyResult>;
}

export const GENESIS_HASH = "0".repeat(64);

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const SENSITIVE_KEY = /pass(word)?|secret|token|api[-_]?key|credential|authorization/i;
const MAX_STRING = 500;

/** Replaces values under sensitive-looking keys and truncates long strings. */
export function redact(value: unknown, depth = 0): unknown {
  if (depth > 6) return "[TRUNCATED]";
  if (typeof value === "string") {
    return value.length > MAX_STRING ? `${value.slice(0, MAX_STRING)}…[${value.length - MAX_STRING} more chars]` : value;
  }
  if (Array.isArray(value)) return value.slice(0, 50).map((v) => redact(v, depth + 1));
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = SENSITIVE_KEY.test(k) ? "[REDACTED]" : redact(v, depth + 1);
    }
    return out;
  }
  return value;
}

/** JSON with object keys sorted recursively, so hashes do not depend on insertion order. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(",")}}`;
}

export function chainHash(prevHash: string, seq: number, event: AuditEvent): string {
  return createHash("sha256").update(`${prevHash}\n${seq}\n${canonicalJson(event)}`, "utf8").digest("hex");
}

function stripChain(r: AuditRecord): AuditEvent {
  const { seq: _s, prevHash: _p, hash: _h, ...event } = r;
  return event;
}

export function verifyChain(records: AuditRecord[]): VerifyResult {
  let prev = GENESIS_HASH;
  for (let i = 0; i < records.length; i++) {
    const r = records[i]!;
    const expectedSeq = i + 1;
    if (r.seq !== expectedSeq) return { ok: false, count: records.length, brokenAt: r.seq, reason: `expected seq ${expectedSeq}` };
    if (r.prevHash !== prev) return { ok: false, count: records.length, brokenAt: r.seq, reason: "prevHash mismatch" };
    if (chainHash(prev, r.seq, stripChain(r)) !== r.hash) {
      return { ok: false, count: records.length, brokenAt: r.seq, reason: "content hash mismatch" };
    }
    prev = r.hash;
  }
  return { ok: true, count: records.length };
}

function applyQuery(records: AuditRecord[], q: AuditQuery): AuditRecord[] {
  const limit = Math.min(Math.max(q.limit ?? 50, 1), 500);
  return records
    .filter((r) => (q.actorId ? r.actorId === q.actorId : true))
    .filter((r) => (q.tool ? r.tool === q.tool : true))
    .filter((r) => (q.outcome ? r.outcome === q.outcome : true))
    .slice(-limit)
    .reverse(); // newest first
}

export function newEventId(): string {
  return randomUUID();
}

// ---------------------------------------------------------------------------
// File sink
// ---------------------------------------------------------------------------

export class FileAuditSink implements AuditSink {
  readonly name = "file";
  private seq = 0;
  private lastHash = GENESIS_HASH;
  /** Serializes appends so the chain is never forked by concurrent calls. */
  private tail: Promise<unknown> = Promise.resolve();

  constructor(private readonly path: string) {
    mkdirSync(dirname(path), { recursive: true });
    const records = this.readAll();
    const last = records.at(-1);
    if (last) {
      this.seq = last.seq;
      this.lastHash = last.hash;
    }
  }

  record(event: AuditEvent): Promise<AuditRecord> {
    const write = this.tail.then(() => {
      const seq = this.seq + 1;
      const rec: AuditRecord = { ...event, seq, prevHash: this.lastHash, hash: chainHash(this.lastHash, seq, event) };
      appendFileSync(this.path, `${JSON.stringify(rec)}\n`, { encoding: "utf8", mode: 0o600 });
      this.seq = seq;
      this.lastHash = rec.hash;
      return rec;
    });
    this.tail = write.catch(() => undefined);
    return write;
  }

  async query(q: AuditQuery): Promise<AuditRecord[]> {
    return applyQuery(this.readAll(), q);
  }

  async verify(): Promise<VerifyResult> {
    return verifyChain(this.readAll());
  }

  private readAll(): AuditRecord[] {
    if (!existsSync(this.path)) return [];
    return readFileSync(this.path, "utf8")
      .split("\n")
      .filter((line) => line.trim().length > 0)
      .map((line) => JSON.parse(line) as AuditRecord);
  }
}

// ---------------------------------------------------------------------------
// HTTP sink (Kotlin audit-service)
// ---------------------------------------------------------------------------

export class HttpAuditSink implements AuditSink {
  readonly name = "http";

  constructor(
    private readonly baseUrl: string,
    private readonly token: string,
    private readonly timeoutMs = 3000,
  ) {}

  async record(event: AuditEvent): Promise<AuditRecord> {
    return this.request<AuditRecord>("POST", "/api/audit/events", event);
  }

  async query(q: AuditQuery): Promise<AuditRecord[]> {
    const params = new URLSearchParams();
    if (q.actorId) params.set("actorId", q.actorId);
    if (q.tool) params.set("tool", q.tool);
    if (q.outcome) params.set("outcome", q.outcome);
    if (q.limit) params.set("limit", String(q.limit));
    const qs = params.toString();
    return this.request<AuditRecord[]>("GET", `/api/audit/events${qs ? `?${qs}` : ""}`);
  }

  async verify(): Promise<VerifyResult> {
    return this.request<VerifyResult>("GET", "/api/audit/verify");
  }

  private async request<T>(method: string, path: string, body?: unknown): Promise<T> {
    const res = await fetch(new URL(path, this.baseUrl), {
      method,
      headers: {
        authorization: `Bearer ${this.token}`,
        ...(body ? { "content-type": "application/json" } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (!res.ok) throw new Error(`audit-service ${method} ${path} → HTTP ${res.status}`);
    return (await res.json()) as T;
  }
}

// ---------------------------------------------------------------------------
// Remote with local fallback
// ---------------------------------------------------------------------------

export class ResilientAuditSink implements AuditSink {
  readonly name: string;

  constructor(
    private readonly primary: AuditSink,
    private readonly fallback: AuditSink,
    private readonly log: (msg: string) => void = (m) => console.error(m),
  ) {
    this.name = `${primary.name}+${fallback.name}-fallback`;
  }

  async record(event: AuditEvent): Promise<AuditRecord> {
    try {
      return await this.primary.record(event);
    } catch (err) {
      this.log(`[audit] primary sink failed (${(err as Error).message}); writing to fallback`);
      return this.fallback.record(event);
    }
  }

  async query(q: AuditQuery): Promise<AuditRecord[]> {
    try {
      return await this.primary.query(q);
    } catch (err) {
      this.log(`[audit] primary query failed (${(err as Error).message}); reading fallback`);
      return this.fallback.query(q);
    }
  }

  async verify(): Promise<VerifyResult> {
    return this.primary.verify();
  }
}
