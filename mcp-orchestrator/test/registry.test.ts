import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { z } from "zod";
import { ServerRegistry, buildScopedEnv, namespaceTool } from "../src/registry/ServerRegistry.js";
import type { ToolPolicy } from "../src/security/policy.js";

const openPolicy = (): ToolPolicy => ({
  readOnlyDefault: false,
  allowedTools: ["demo.*"],
  deniedTools: [],
  dangerousTools: { mode: "allow", requireApproval: false },
  agentPolicies: {},
});

describe("namespaceTool", () => {
  it("namespaces server.tool, sanitizing", () => {
    expect(namespaceTool("demo", "read_file")).toBe("demo.read_file");
    expect(namespaceTool("my server", "do-thing")).toBe("my_server.do-thing");
  });
});

describe("buildScopedEnv (no inherit-all)", () => {
  it("passes only a minimal safe base + explicitly mapped keys", () => {
    const parent = { PATH: "/usr/bin", HOME: "/h", SECRET_KEY: "topsecret", OTHER: "x" };
    const env = buildScopedEnv(parent, { MY_KEY: "mapped" });
    expect(env.PATH).toBe("/usr/bin");
    expect(env.MY_KEY).toBe("mapped");
    expect(env.SECRET_KEY).toBeUndefined(); // NOT inherited
    expect(env.OTHER).toBeUndefined();
  });
});

describe("ServerRegistry dynamic tool loading (in-memory transport)", () => {
  let registry: ServerRegistry;
  let server: McpServer;
  let serverTransport: InMemoryTransport;

  beforeAll(async () => {
    server = new McpServer({ name: "demo", version: "1.0.0" });
    server.registerTool(
      "read_file",
      { description: "read a file", inputSchema: { path: z.string() } },
      async ({ path }) => ({ content: [{ type: "text", text: `contents-of-${path}` }] }),
    );
    const [clientTransport, sTransport] = InMemoryTransport.createLinkedPair();
    serverTransport = sTransport;
    await server.connect(serverTransport);

    registry = new ServerRegistry(openPolicy(), { audit: async () => {} });
    await registry.connect(
      { id: "demo", transport: "memory", enabled: true, allowedAgentIds: [] },
      async () => clientTransport,
    );
  });

  afterAll(async () => {
    await registry.close();
    await server.close();
  });

  it("discovers downstream tools and namespaces them", () => {
    const tools = registry.listTools();
    expect(tools.some((t) => t.name === "demo.read_file")).toBe(true);
    expect(tools[0]!.server).toBe("demo");
  });

  it("routes a namespaced call to the right server", async () => {
    const res = await registry.callTool("demo.read_file", { path: "x.txt" }, { agent: "a" });
    expect(res.ok).toBe(true);
    const text = JSON.stringify(res.content);
    expect(text).toContain("contents-of-x.txt");
  });

  it("denies unknown namespaced tool", async () => {
    const res = await registry.callTool("demo.nope", {}, { agent: "a" });
    expect(res.ok).toBe(false);
  });

  it("enforces policy on call (deny-by-default)", async () => {
    const closed = new ServerRegistry(
      { readOnlyDefault: true, allowedTools: [], deniedTools: [], dangerousTools: { mode: "deny", requireApproval: true }, agentPolicies: {} },
      { audit: async () => {} },
    );
    const res = await closed.callTool("demo.read_file", {}, { agent: "a" });
    expect(res.ok).toBe(false);
  });
});
