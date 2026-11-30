/**
 * Multi-agent orchestration.
 *
 * v1 deliberately does NOT embed an LLM. The connecting MCP client (your agent)
 * is the brain; this module provides secure routing + dispatch + aggregation.
 * "multi-agent" = specialist agents, each with its own least-privilege tool
 * allowlist and server set, behind a supervisor router.
 */
import type { ToolPolicy } from "../security/policy.js";

export type AgentKind = "cybersecurity" | "utility" | "first-party" | "mcp-backed";

export interface Agent {
  id: string;
  name: string;
  kind: AgentKind;
  description: string;
  /** keyword router hints */
  keywords: string[];
  /** Glob `server.tool` / `server.*` / `*`. Deny-by-default: empty = no tools. */
  allowedTools: string[];
  /** downstream MCP server ids this agent may use */
  servers: string[];
  /** optional system prompt handed to the connecting LLM client */
  systemPrompt?: string;
  /** safety notes, e.g. authorization requirements */
  safetyNotes?: string;
}

export interface ToolCall {
  server: string;
  name: string;
  args?: Record<string, unknown>;
}

export interface OrchestratorResult {
  ok: boolean;
  agentId: string;
  routedReason?: string;
  tool?: { server: string; name: string };
  content?: unknown;
  error?: string;
  /** number of dispatch attempts; always <= maxSteps (bounded) */
  steps: number;
}

export interface RunRequest {
  task: string;
  /** force a specific agent; otherwise keyword-routed */
  agentId?: string;
  /** if provided, dispatch a specific tool after routing */
  tool?: ToolCall;
  /** bound */
  maxSteps?: number;
}

export type Dispatcher = (agent: Agent, call: ToolCall) => Promise<{ ok: boolean; content?: unknown; error?: string }>;

function matchPattern(pattern: string, key: string): boolean {
  if (pattern === "*") return true;
  if (pattern === key) return true;
  if (pattern.endsWith(".*")) {
    const prefix = pattern.slice(0, -1);
    return key.startsWith(prefix) || key === pattern.slice(0, -2);
  }
  return false;
}

export function isAgentToolAllowed(agent: Agent, call: ToolCall): boolean {
  const key = `${call.server}.${call.name}`;
  if (!agent.servers.includes(call.server) && !agent.servers.includes("*")) return false;
  return agent.allowedTools.some((p) => matchPattern(p, key));
}

/** Keyword router. Falls back to a stable default agent. */
export function routeToAgent(task: string, agents: Agent[]): Agent {
  if (agents.length === 0) throw new Error("no agents registered");
  const t = task.toLowerCase();
  let best: { agent: Agent; score: number } | null = null;
  for (const agent of agents) {
    let score = 0;
    for (const kw of agent.keywords) {
      if (kw && t.includes(kw.toLowerCase())) score += 1;
    }
    if (agent.kind === "cybersecurity" && /(security|vuln|owasp|scan|attack|threat|exploit|pentest|cve|malware|android|apk)/i.test(task)) {
      score += 1;
    }
    if (score > (best?.score ?? 0)) best = { agent, score };
  }
  if (best) return best.agent;
  // stable fallback: prefer utility, else first
  return agents.find((a) => a.kind === "utility") ?? agents[0]!;
}

export class Orchestrator {
  private agents = new Map<string, Agent>();
  private dispatcher: Dispatcher = async () => ({ ok: false, error: "no dispatcher configured" });

  registerAgent(agent: Agent): void {
    this.agents.set(agent.id, agent);
  }

  getAgent(id: string): Agent | undefined {
    return this.agents.get(id);
  }

  listAgents(): Agent[] {
    return [...this.agents.values()];
  }

  setDispatcher(d: Dispatcher): void {
    this.dispatcher = d;
  }

  async run(req: RunRequest): Promise<OrchestratorResult> {
    const maxSteps = Math.max(1, Math.min(req.maxSteps ?? 1, 8));
    const agents = this.listAgents();
    let agent: Agent;
    let reason: string;
    if (req.agentId) {
      const a = this.agents.get(req.agentId);
      if (!a) return { ok: false, agentId: req.agentId, error: `unknown agent "${req.agentId}"`, steps: 0 };
      agent = a;
      reason = "explicit agentId";
    } else {
      agent = routeToAgent(req.task, agents);
      reason = "keyword-routed";
    }

    if (!req.tool) {
      // No concrete tool requested: return routing + available scope, no dispatch.
      return { ok: true, agentId: agent.id, routedReason: reason, content: { agent, note: "no tool requested; returning routing only" }, steps: 0 };
    }

    if (!isAgentToolAllowed(agent, req.tool)) {
      return {
        ok: false,
        agentId: agent.id,
        routedReason: reason,
        tool: { server: req.tool.server, name: req.tool.name },
        error: `tool "${req.tool.server}.${req.tool.name}" not permitted for agent "${agent.id}" (denied)`,
        steps: 0,
      };
    }

    let steps = 0;
    // bounded: single dispatch in v1 (no autonomous tool-loop without an LLM brain)
    steps += 1;
    try {
      const r = await this.dispatcher(agent, req.tool);
      return {
        ok: r.ok,
        agentId: agent.id,
        routedReason: reason,
        tool: { server: req.tool.server, name: req.tool.name },
        content: r.content,
        error: r.error,
        steps: Math.min(steps, maxSteps),
      };
    } catch (err) {
      return {
        ok: false,
        agentId: agent.id,
        routedReason: reason,
        tool: { server: req.tool.server, name: req.tool.name },
        error: `dispatch error: ${err instanceof Error ? err.message : String(err)}`,
        steps: steps,
      };
    }
  }
}
