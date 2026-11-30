/**
 * Append-only, hash-chained audit log. Tamper-evident. Redacts secrets and
 * never records raw env / secret fields. (mcp-server-security 9.)
 *
 * Order matters: sanitize + redact BEFORE computing the chain hash, so
 * verifyChain() can recompute it from the persisted line.
 */
import { createHash } from "node:crypto";
import { appendFile, mkdir, readFile } from "node:fs/promises";
import { dirname } from "node:path";
import { redactSecrets, stripSecretKeys } from "./secrets.js";

export interface AuditEvent {
  seq: number;
  ts: string;
  type: string;
  ok: boolean;
  server?: string;
  tool?: string;
  agent?: string;
  detail?: string;
  prevHash: string;
  hash: string;
  [k: string]: unknown;
}

export type AuditEventInput = Omit<AuditEvent, "seq" | "ts" | "prevHash" | "hash"> & Record<string, unknown>;

const GENESIS = "GENESIS_MCP_ORCHESTRATOR_V1";

function canonical(v: unknown): string {
  return JSON.stringify(sortKeys(v));
}

function sortKeys(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(sortKeys);
  if (v && typeof v === "object") {
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(v as Record<string, unknown>).sort()) {
      out[k] = sortKeys((v as Record<string, unknown>)[k]);
    }
    return out;
  }
  return v;
}

function hashEntry(prevHash: string, body: Omit<AuditEvent, "hash">): string {
  return createHash("sha256").update(prevHash + "\n" + canonical(body)).digest("hex");
}

export class AuditLog {
  private lastHash: string = GENESIS;
  private seq = 0;
  private ready: Promise<void>;
  private queue: Promise<void> = Promise.resolve();
  private readonly secretValues: string[];

  constructor(
    private readonly filePath: string,
    opts: { secretValues?: string[] } = {},
  ) {
    this.secretValues = opts.secretValues ?? [];
    this.ready = this.init();
  }

  private async init(): Promise<void> {
    try {
      const raw = await readFile(this.filePath, "utf8");
      const lines = raw.split(/\r?\n/).filter((l) => l.trim() !== "");
      const last = lines[lines.length - 1];
      if (last) {
        const e = JSON.parse(last) as AuditEvent;
        this.lastHash = e.hash;
        this.seq = e.seq + 1;
      }
    } catch {
      // no existing log
    }
    await mkdir(dirname(this.filePath), { recursive: true }).catch(() => {});
  }

  append(input: AuditEventInput): Promise<AuditEvent> {
    const result = this.queue.then(async () => {
      await this.ready;
      // 1) strip secret keys + env; 2) reduce raw args to key names
      const cleaned: Record<string, unknown> = stripSecretKeys({ ...input });
      if ("args" in cleaned) {
        const a = cleaned.args;
        delete cleaned.args;
        if (a && typeof a === "object") cleaned.argKeys = Object.keys(a as object);
      }
      const prelim = { seq: this.seq, ts: new Date().toISOString(), ...cleaned, prevHash: this.lastHash };
      // 3) redact known secret values; 4) hash the redacted body
      const bodyJson = redactSecrets(JSON.stringify(prelim), this.secretValues);
      const body = JSON.parse(bodyJson) as Omit<AuditEvent, "hash">;
      const event = { ...body, hash: hashEntry(this.lastHash, body) } as AuditEvent;
      await appendFile(this.filePath, JSON.stringify(event) + "\n", "utf8");
      this.lastHash = event.hash;
      this.seq += 1;
      return event;
    });
    this.queue = result.then(
      () => undefined,
      () => undefined,
    );
    return result;
  }

  async read(): Promise<AuditEvent[]> {
    await this.ready;
    await this.queue;
    try {
      const raw = await readFile(this.filePath, "utf8");
      return raw
        .split(/\r?\n/)
        .filter((l) => l.trim() !== "")
        .map((l) => JSON.parse(l) as AuditEvent);
    } catch {
      return [];
    }
  }
}

export function verifyChain(events: AuditEvent[]): { ok: boolean; brokenAt: number | null } {
  let prev = GENESIS;
  for (const e of events) {
    if (e.prevHash !== prev) return { ok: false, brokenAt: e.seq };
    const body = { ...e } as Record<string, unknown>;
    delete body.hash;
    const recomputed = hashEntry(prev, body as Omit<AuditEvent, "hash">);
    if (recomputed !== e.hash) return { ok: false, brokenAt: e.seq };
    prev = e.hash;
  }
  return { ok: true, brokenAt: null };
}
