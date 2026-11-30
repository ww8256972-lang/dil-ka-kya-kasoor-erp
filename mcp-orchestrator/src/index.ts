#!/usr/bin/env node
/**
 * mcp-orchestrator CLI + stdio MCP server.
 *
 * Commands:
 *   serve            Start stdio MCP server (default).
 *   catalog          Rebuild catalog.json from cloned awesome lists.
 *   list-agents      Print registered agents.
 *   list-tools       Print dynamically loaded downstream tools.
 *   verify-audit     Verify hash-chained audit log.
 */
import { readFileSync, existsSync } from "node:fs";
import { resolve, join } from "node:path";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { Orchestrator } from "./orchestrator/Orchestrator.js";
import { registerFirstPartyAgents } from "./firstparty/projectAgents.js";
import { ServerRegistry, ServerConfigSchema } from "./registry/ServerRegistry.js";
import { DEFAULT_POLICY, type ToolPolicy } from "./security/policy.js";
import { AuditLog, verifyChain } from "./security/audit.js";
import { collectSecretValues, loadDotEnv } from "./security/secrets.js";
import { createServer } from "./server.js";
import type { CatalogEntry } from "./catalog/parseAwesomeLists.js";

function configDir(): string {
  return process.env.MCP_ORCHESTRATOR_CONFIG_DIR ?? join(process.cwd(), "config");
}

function auditPath(): string {
  return process.env.MCP_ORCHESTRATOR_AUDIT_LOG ?? join(process.cwd(), "audit", "audit.log.jsonl");
}

let lastPolicyFile: string | null = null;
let lastPolicyOk = false;

function loadPolicy(): ToolPolicy {
  // read config/policy.json if present; else policy.example.json; explicit env overrides. NOT silently reset on error.
  const candidates = process.env.MCP_ORCHESTRATOR_POLICY_FILE
    ? [process.env.MCP_ORCHESTRATOR_POLICY_FILE]
    : [join(configDir(), "policy.json"), join(configDir(), "policy.example.json")];
  for (const p of candidates) {
    try {
      if (!existsSync(p)) continue;
      const parsed = JSON.parse(readFileSync(p, "utf8"));
      lastPolicyFile = p;
      lastPolicyOk = true;
      // deep-merge nested dangerousTools; deny-by-default
      return {
        ...DEFAULT_POLICY,
        ...parsed,
        dangerousTools: { ...DEFAULT_POLICY.dangerousTools, ...(parsed.dangerousTools ?? {}) },
        agentPolicies: parsed.agentPolicies ?? DEFAULT_POLICY.agentPolicies,
        allowedTools: Array.isArray(parsed.allowedTools) ? parsed.allowedTools : DEFAULT_POLICY.allowedTools,
        deniedTools: Array.isArray(parsed.deniedTools) ? parsed.deniedTools : DEFAULT_POLICY.deniedTools,
        readOnlyDefault: typeof parsed.readOnlyDefault === "boolean" ? parsed.readOnlyDefault : DEFAULT_POLICY.readOnlyDefault,
      };
    } catch (err) {
      lastPolicyFile = p;
      lastPolicyOk = false;
      console.error(`[mcp-orchestrator] policy file "${p}" malformed: ${err instanceof Error ? err.message : String(err)}; falling back to DENY-ALL`);
    }
  }
  lastPolicyOk = false;
  return DEFAULT_POLICY; // deny-by-default; nothing silently applied
}

export function policyStatus(): { policyFile: string | null; policyOk: boolean } {
  return { policyFile: lastPolicyFile, policyOk: lastPolicyOk };
}

function loadCatalog(): CatalogEntry[] {
  const p = join(process.cwd(), "catalog.json");
  try {
    if (existsSync(p)) return (JSON.parse(readFileSync(p, "utf8")).entries ?? []) as CatalogEntry[];
  } catch {
    /* ignore */
  }
  return [];
}

async function buildRuntime() {
  // env-based configuration; .env (gitignored) loaded, process env wins, fail-closed at use sites
  loadDotEnv(resolve(process.cwd(), ".env"));
  const policy = loadPolicy();
  const audit = new AuditLog(auditPath(), { secretValues: collectSecretValues(process.env) });
  const registry = new ServerRegistry(policy, {
    processEnv: process.env,
    audit: (e) => audit.append(e),
  });

  // dynamic tool loading: optional servers.json; NOTHING connects unless enabled:true
  const serversFile = join(configDir(), "servers.json");
  if (existsSync(serversFile)) {
    try {
      const raw = JSON.parse(readFileSync(serversFile, "utf8"));
      const list = Array.isArray(raw) ? raw : (raw.servers ?? []);
      for (const s of list) {
        try {
          await registry.connect(ServerConfigSchema.parse(s));
        } catch (err) {
          // a single misconfigured server must not take down the orchestrator; surface as audit
          await audit.append({ type: "server.connect.error", ok: false, server: String(s?.id ?? "?"), detail: err instanceof Error ? err.message : String(err) });
        }
      }
    } catch {
      /* ignore malformed servers.json */
    }
  }

  const orchestrator = new Orchestrator();
  registerFirstPartyAgents(orchestrator);
  orchestrator.setDispatcher(async (_agent, call) => {
    const res = await registry.callTool(`${call.server}.${call.name}`, call.args ?? {}, { agent: _agent.id });
    return { ok: res.ok, content: res.content, error: res.error };
  });

  return { orchestrator, registry, audit, policy };
}

async function main(): Promise<void> {
  const cmd = process.argv[2] ?? "serve";
  if (cmd === "catalog") {
    const { buildCatalog } = await import("./catalog/buildCatalog.js");
    void buildCatalog;
    console.error("run: pnpm catalog");
    return;
  }

  const rt = await buildRuntime();

  if (cmd === "list-agents") {
    console.log(JSON.stringify(rt.orchestrator.listAgents(), null, 2));
  } else if (cmd === "list-tools") {
    console.log(JSON.stringify(rt.registry.listTools(), null, 2));
  } else if (cmd === "verify-audit") {
    const events = await rt.audit.read();
    console.log(JSON.stringify({ events: events.length, ...verifyChain(events) }, null, 2));
  } else {
    const server = createServer({ orchestrator: rt.orchestrator, registry: rt.registry, audit: rt.audit, catalog: loadCatalog });
    const transport = new StdioServerTransport();
    await server.connect(transport);
    // stdio server runs until client disconnects
    const shutdown = async () => {
      await rt.registry.close();
      await server.close();
      process.exit(0);
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
  }
}

main().catch((err) => {
  console.error("mcp-orchestrator fatal:", err instanceof Error ? err.message : String(err));
  process.exit(1);
});
