import { describe, it, expect } from "vitest";
import {
  isToolAllowed,
  classifyToolRisk,
  type ToolPolicy,
  type ToolRequest,
} from "../src/security/policy.js";

const req = (tool: string, server = "s", agent = "a"): ToolRequest => ({ server, tool, agent });

describe("classifyToolRisk", () => {
  it("flags dangerous/destructive tool names as high/critical", () => {
    expect(["high", "critical"]).toContain(classifyToolRisk("delete_file"));
    expect(["high", "critical"]).toContain(classifyToolRisk("execute_command"));
    expect(["high", "critical"]).toContain(classifyToolRisk("run_shell"));
    expect(["high", "critical"]).toContain(classifyToolRisk("drop_table"));
    expect(["high", "critical"]).toContain(classifyToolRisk("send_message"));
  });
  it("marks read-only names low", () => {
    expect(classifyToolRisk("read_file")).toBe("low");
    expect(classifyToolRisk("list_directory")).toBe("low");
    expect(classifyToolRisk("search")).toBe("low");
    expect(classifyToolRisk("get_status")).toBe("low");
  });
});

describe("isToolAllowed (deny-by-default)", () => {
  const base: ToolPolicy = {
    readOnlyDefault: true,
    allowedTools: [],
    deniedTools: [],
    dangerousTools: { mode: "deny", requireApproval: true },
    agentPolicies: {},
  };

  it("denies everything when no allowlist entry (deny-by-default)", () => {
    expect(isToolAllowed(base, req("read_file"))).toBe(false);
  });

  it("allows explicitly allowlisted read-only tool", () => {
    const p: ToolPolicy = { ...base, allowedTools: ["s.read_file"] };
    expect(isToolAllowed(p, req("read_file"))).toBe(true);
  });

  it("supports wildcard allowlist", () => {
    const p: ToolPolicy = { ...base, allowedTools: ["s.*"], readOnlyDefault: false };
    expect(isToolAllowed(p, req("anything"))).toBe(true);
  });

  it("explicit deny takes precedence over allow", () => {
    const p: ToolPolicy = { ...base, allowedTools: ["s.*"], deniedTools: ["s.delete_file"], readOnlyDefault: false };
    expect(isToolAllowed(p, req("delete_file"))).toBe(false);
    expect(isToolAllowed(p, req("read_file"))).toBe(true);
  });

  it("blocks dangerous tools by default even if allowlisted", () => {
    const p: ToolPolicy = { ...base, allowedTools: ["s.execute_command"], readOnlyDefault: false };
    expect(isToolAllowed(p, req("execute_command"))).toBe(false);
  });

  it("readOnlyDefault blocks non-read-only tools unless explicitly allowed", () => {
    const p: ToolPolicy = { ...base, allowedTools: ["s.*"], readOnlyDefault: true };
    expect(isToolAllowed(p, req("write_file"))).toBe(false);
    expect(isToolAllowed(p, req("read_file"))).toBe(true);
  });

  it("per-agent policy narrows access", () => {
    const p: ToolPolicy = {
      ...base,
      readOnlyDefault: false,
      allowedTools: ["s.*"],
      agentPolicies: { a: { allowedTools: ["s.read_file"], deniedTools: [] } },
    };
    expect(isToolAllowed(p, req("read_file", "s", "a"))).toBe(true);
    expect(isToolAllowed(p, req("read_file", "s", "other"))).toBe(true);
    expect(isToolAllowed(p, req("write_file", "s", "a"))).toBe(false); // agent allowlist narrows
  });
});
