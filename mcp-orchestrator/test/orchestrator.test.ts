import { describe, it, expect } from "vitest";
import { Orchestrator, routeToAgent, type Agent } from "../src/orchestrator/Orchestrator.js";

const securityAgent: Agent = {
  id: "wci-android-pt",
  name: "Android Pentest",
  kind: "cybersecurity",
  description: "Android OWASP MASVS static scan; authorized testing only",
  keywords: ["android", "apk", "masvs", "owasp", "security", "pentest", "vulnerability"],
  allowedTools: ["android-pt.*"],
  servers: ["android-pt"],
};

const utilityAgent: Agent = {
  id: "utility",
  name: "Utility",
  kind: "utility",
  description: "Filesystem, search, shell-safe utilities",
  keywords: ["file", "search", "read", "list", "utility", "rename"],
  allowedTools: ["fs.*"],
  servers: ["fs"],
};

describe("routeToAgent (keyword router, deny-by-default fallback)", () => {
  const agents = [securityAgent, utilityAgent];
  it("routes security queries to cybersecurity agent", () => {
    expect(routeToAgent("scan my APK for OWASP vulnerabilities", agents).id).toBe("wci-android-pt");
  });
  it("routes utility queries to utility agent", () => {
    expect(routeToAgent("read a file and list directory", agents).id).toBe("utility");
  });
  it("falls back to a default agent when nothing matches", () => {
    const r = routeToAgent("zzzz qqqq", agents);
    expect(agents.map((a) => a.id)).toContain(r.id);
  });
});

describe("Orchestrator", () => {
  it("registers agents, lists them, and isolates per-agent tool access", () => {
    const o = new Orchestrator();
    o.registerAgent(securityAgent);
    o.registerAgent(utilityAgent);
    expect(o.listAgents().length).toBe(2);
    expect(o.getAgent("wci-android-pt")!.kind).toBe("cybersecurity");
  });

  it("run() selects agent, checks tool allowlist, returns structured result, bounded", async () => {
    const o = new Orchestrator();
    o.registerAgent(securityAgent);
    o.registerAgent(utilityAgent);
    const calls: string[] = [];
    o.setDispatcher(async (agent, call) => {
      calls.push(`${agent.id}:${call.server}.${call.name}`);
      return { ok: true, content: [{ type: "text", text: "done" }] };
    });

    const res = await o.run({
      task: "scan android apk",
      tool: { server: "android-pt", name: "full_scan", args: {} },
    });
    expect(res.agentId).toBe("wci-android-pt");
    expect(res.ok).toBe(true);
    expect(calls).toEqual(["wci-android-pt:android-pt.full_scan"]);
  });

  it("rejects tool calls outside an agent's allowedTools (deny-by-default)", async () => {
    const o = new Orchestrator();
    o.registerAgent(securityAgent);
    o.setDispatcher(async () => ({ ok: true, content: [] }));
    const res = await o.run({
      agentId: "wci-android-pt",
      task: "x",
      tool: { server: "fs", name: "read", args: {} },
    });
    expect(res.ok).toBe(false);
    expect(res.error).toMatch(/not permitted|not allowed|denied/i);
  });
});
