/**
 * MCP server exposing unified, policy-checked orchestration tools.
 * stdio transport; local-first; no network. Read-only + safe by default.
 */
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { Orchestrator, isAgentToolAllowed } from "./orchestrator/Orchestrator.js";
import { ServerRegistry } from "./registry/ServerRegistry.js";
import { filterCatalog, type CatalogEntry, type CatalogKind } from "./catalog/parseAwesomeLists.js";
import { verifyChain, type AuditLog } from "./security/audit.js";

export interface ServerDeps {
  orchestrator: Orchestrator;
  registry: ServerRegistry;
  audit: AuditLog;
  catalog: () => CatalogEntry[];
  name?: string;
  version?: string;
}

const READONLY = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false } as const;

function text(payload: unknown) {
  return { content: [{ type: "text" as const, text: JSON.stringify(payload, null, 2) }] };
}

export function createServer(deps: ServerDeps): McpServer {
  const { orchestrator, registry, audit, catalog } = deps;
  const server = new McpServer({ name: deps.name ?? "mcp-orchestrator", version: deps.version ?? "0.1.0" });

  server.registerTool(
    "orchestrator_status",
    { title: "Status", description: "Health + counts (agents, servers, tools, catalog).", inputSchema: {}, annotations: READONLY },
    async () => {
      const cat = catalog();
      return text({
        ok: true,
        agents: orchestrator.listAgents().length,
        servers: registry.listServers(),
        tools: registry.listTools().length,
        catalog: {
          total: cat.length,
          cybersecurity: cat.filter((e) => e.kinds.includes("cybersecurity")).length,
          utility: cat.filter((e) => e.kinds.includes("utility")).length,
          note: "catalog entries are listed-not-verified; nothing is enabled by default",
        },
        transport: "stdio",
        security: "deny-by-default policy; scoped env; hash-chained audit; no secret logging",
      });
    },
  );

  server.registerTool(
    "orchestrator_list_agents",
    { title: "List agents", description: "List registered agents (cybersecurity + utility + first-party) with least-privilege scope.", inputSchema: {}, annotations: READONLY },
    async () => text({ agents: orchestrator.listAgents() }),
  );

  server.registerTool(
    "orchestrator_list_catalog",
    {
      title: "List catalog",
      description: "Search the safe-by-default catalog built from Awesome-MCP-Servers + Awesome-LLM-Apps. Entries are NOT verified; NOT enabled.",
      inputSchema: {
        kind: z.enum(["cybersecurity", "utility"]).optional(),
        categoryAnchor: z.string().optional(),
        query: z.string().optional(),
        source: z.string().optional(),
        limit: z.number().int().positive().max(500).default(50),
      },
      annotations: READONLY,
    },
    async ({ kind, categoryAnchor, query, source, limit }) => {
      const filtered = filterCatalog(catalog(), { kind: kind as CatalogKind | undefined, categoryAnchor, query, source });
      return text({ count: filtered.length, entries: filtered.slice(0, limit) });
    },
  );

  server.registerTool(
    "orchestrator_list_tools",
    { title: "List tools", description: "List dynamically loaded downstream MCP tools (namespaced server.tool).", inputSchema: {}, annotations: READONLY },
    async () => text({ tools: registry.listTools() }),
  );

  server.registerTool(
    "orchestrator_run_task",
    {
      title: "Run task",
      description: "Route a task to a specialist agent. Optionally dispatch a policy-checked tool. Deny-by-default.",
      inputSchema: {
        task: z.string().min(1),
        agentId: z.string().optional(),
        toolServer: z.string().optional(),
        toolName: z.string().optional(),
        toolArgs: z.record(z.unknown()).optional(),
      },
      annotations: READONLY,
    },
    async ({ task, agentId, toolServer, toolName, toolArgs }) => {
      // route via orchestrator, then dispatch through registry (double-checked)
      const routed = await orchestrator.run({ task, agentId, maxSteps: 1 });
      if (toolName && toolServer) {
        const agent = orchestrator.getAgent(routed.agentId);
        const call = { server: toolServer, name: toolName, args: toolArgs ?? {} };
        if (agent && !isAgentToolAllowed(agent, call)) {
          return text({ ok: false, agentId: routed.agentId, error: `tool not permitted for agent (denied)` });
        }
        const res = await registry.callTool(`${toolServer}.${toolName}`, toolArgs ?? {}, { agent: routed.agentId });
        return text({ routed, toolResult: res });
      }
      return text(routed);
    },
  );

  server.registerTool(
    "orchestrator_call_tool",
    {
      title: "Call tool",
      description: "Call a namespaced downstream MCP tool `server.tool`. Policy-checked; audited; deny-by-default.",
      inputSchema: {
        name: z.string().min(1).describe("namespaced server.tool"),
        args: z.record(z.unknown()).optional(),
        agent: z.string().default("mcp-client"),
      },
      annotations: READONLY,
    },
    async ({ name, args, agent }) => {
      const res = await registry.callTool(name, args ?? {}, { agent });
      return text(res);
    },
  );

  server.registerTool(
    "orchestrator_verify_audit",
    { title: "Verify audit", description: "Verify the hash-chained audit log is intact.", inputSchema: {}, annotations: READONLY },
    async () => {
      const events = await audit.read();
      return text({ events: events.length, ...verifyChain(events) });
    },
  );

  return server;
}
