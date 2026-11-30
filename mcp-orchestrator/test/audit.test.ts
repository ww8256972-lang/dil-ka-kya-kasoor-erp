import { describe, it, expect } from "vitest";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AuditLog, verifyChain, type AuditEvent } from "../src/security/audit.js";

const tmpLog = () => join(mkdtempSync(join(tmpdir(), "audit-")), "audit.jsonl");

describe("AuditLog (append-only, hash-chained)", () => {
  it("appends events and verifies an intact chain", async () => {
    const log = new AuditLog(tmpLog(), { secretValues: [] });
    await log.append({ type: "tool.call", server: "s", tool: "read_file", agent: "a", ok: true });
    await log.append({ type: "tool.call", server: "s", tool: "list", agent: "a", ok: true });
    await log.append({ type: "policy.deny", server: "s", tool: "execute_command", agent: "a", ok: false });
    const events = await log.read();
    expect(events.length).toBe(3);
    expect(verifyChain(events)).toEqual({ ok: true, brokenAt: null });
    expect(events[1]!.prevHash).toBe(events[0]!.hash);
  });

  it("detects tampering (broken chain)", async () => {
    const log = new AuditLog(tmpLog(), { secretValues: [] });
    await log.append({ type: "a", ok: true });
    await log.append({ type: "b", ok: true });
    const events = await log.read();
    const tampered: AuditEvent[] = [events[0]!, { ...events[1]!, type: "b-modified" }];
    expect(verifyChain(tampered).ok).toBe(false);
  });

  it("redacts secret values in recorded fields", async () => {
    const log = new AuditLog(tmpLog(), { secretValues: ["SUPERSECRET", "ghp_token123"] });
    await log.append({ type: "tool.call", server: "s", tool: "x", ok: true, detail: "used SUPERSECRET and ghp_token123" });
    const [e] = await log.read();
    expect(JSON.stringify(e)).not.toContain("SUPERSECRET");
    expect(JSON.stringify(e)).not.toContain("ghp_token123");
    expect(JSON.stringify(e)).toContain("[REDACTED]");
  });

  it("never records raw env / secret fields", async () => {
    const log = new AuditLog(tmpLog(), { secretValues: [] });
    // @ts-expect-error intentionally passing a secret-ish field
    await log.append({ type: "tool.call", ok: true, env: { API_KEY: "leak" }, args: { token: "leak" } });
    const [e] = await log.read();
    expect(JSON.stringify(e)).not.toContain("leak");
  });
});
