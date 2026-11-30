/**
 * Tool authorization. Deny-by-default. Explicit deny wins. Per-agent narrowing.
 * Dangerous tools blocked by default. Read-only default.
 * (mcp-server-security 4/5 + project zero-trust posture.)
 */

export type ToolRisk = "low" | "medium" | "high" | "critical";

export interface ToolPolicy {
  /** If true, non-read-only tools are blocked unless read-only can't be inferred + explicitly allowed. */
  readOnlyDefault: boolean;
  /** Glob patterns `server.tool`, `server.*`, `*`. Empty = deny all. */
  allowedTools: string[];
  /** Glob patterns; explicit deny takes precedence. */
  deniedTools: string[];
  /** How to treat high/critical-risk tools. */
  dangerousTools: { mode: "deny" | "allow" | "require_approval"; requireApproval: boolean };
  /** Per-agent narrowing. Agent lists are intersected with global. */
  agentPolicies: Record<string, { allowedTools?: string[]; deniedTools?: string[] }>;
}

export interface ToolRequest {
  server: string;
  tool: string;
  agent: string;
}

const DANGEROUS_RE =
  /(exec|execute|shell|bash|cmd|command|run_?code|eval|spawn|fork|delete|remove|drop|truncate|destroy|wipe|format|kill|terminate|write|create|update|insert|upsert|send|publish|post|pay|transfer|withdraw|deploy|apply|commit|push|chmod|chown|sudo|set_?secret|revoke|grant|admin)/i;

const READONLY_RE = /(^|_)(read|list|get|search|find|query|fetch|show|describe|inspect|status|scan|view|head|stat|info|lookup|check|verify|count|exists|ping|health|echo)(_|$)/i;

export function classifyToolRisk(tool: string): ToolRisk {
  const t = tool.toLowerCase();
  if (DANGEROUS_RE.test(t)) {
    // writes/exec are high; destructive verbs critical
    if (/(delete|drop|destroy|wipe|truncate|kill|terminate|format|sudo|admin|revoke|grant|pay|transfer|withdraw|exec|execute|shell|command|run_?code|eval|spawn)/i.test(t)) {
      return "critical";
    }
    return "high";
  }
  if (READONLY_RE.test(t)) return "low";
  return "medium";
}

function isReadOnly(tool: string): boolean {
  return classifyToolRisk(tool) === "low";
}

/**
 * Glob match. Supports: `*` (all), exact, `server.*`, `prefix*`, `*suffix`,
 * `*contains*`, `server.tool`. Shared by allow + deny (single source of truth).
 */
function canon(s: string): string {
  return s.replace(/[^A-Za-z0-9_.*]/g, "_");
}

export function matchPattern(patternIn: string, keyIn: string): boolean {
  const pattern = canon(patternIn);
  const key = canon(keyIn);
  if (pattern === "*") return true;
  if (pattern === key) return true;
  if (!pattern.includes("*")) return false;
  const re = new RegExp("^" + pattern.split("*").map(escapeRe).join(".*") + "$");
  return re.test(key);
}

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function matchAny(patterns: string[] | undefined, key: string): boolean {
  if (!patterns || patterns.length === 0) return false;
  return patterns.some((p) => matchPattern(p, key));
}

export function isToolAllowed(policy: ToolPolicy, req: ToolRequest): boolean {
  try {
    return isToolAllowedInner(policy, req);
  } catch {
    return false; // malformed policy => deny
  }
}

function isToolAllowedInner(policy: ToolPolicy, req: ToolRequest): boolean {
  const key = `${req.server}.${req.tool}`;

  // explicit deny wins (global + per-agent + wildcard)
  if (matchAny(policy.deniedTools, key)) return false;
  const agent = policy.agentPolicies[req.agent];
  if (agent && matchAny(agent.deniedTools, key)) return false;
  if (matchAny(policy.deniedTools, `${req.server}.*`)) return false;

  // global allowlist (deny-by-default)
  if (!matchAny(policy.allowedTools, key)) return false;

  // per-agent narrowing: if agent has its own allowlist, must match it too
  if (agent && agent.allowedTools && agent.allowedTools.length > 0 && !matchAny(agent.allowedTools, key)) {
    return false;
  }

  // read-only default: block non-readonly tools
  if (policy.readOnlyDefault && !isReadOnly(req.tool)) return false;

  // dangerous tools
  const risk = classifyToolRisk(req.tool);
  if (risk === "high" || risk === "critical") {
    // "require_approval" FAILS CLOSED until an explicit approval is supplied
    if (policy.dangerousTools.mode === "deny" || policy.dangerousTools.mode === "require_approval") return false;
  }

  return true;
}

export const DEFAULT_POLICY: ToolPolicy = {
  readOnlyDefault: true,
  allowedTools: [],
  deniedTools: [],
  dangerousTools: { mode: "deny", requireApproval: true },
  agentPolicies: {},
};
