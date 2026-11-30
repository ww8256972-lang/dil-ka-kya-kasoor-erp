/**
 * Dynamic tool loading.
 *
 * Reads downstream MCP server configs, connects them, discovers tools
 * (tools/list), namespaces `server.tool`, routes calls, enforces ToolPolicy,
 * scopes child env, and emits audit events. Nothing connects unless `enabled`.
 *
 * Security (mcp-server-security 3/4/5 + project zero-trust):
 *  - version-pinned entrypoints; NO `npx -y` default
 *  - per-server scoped env; whole env NOT inherited
 *  - deny-by-default policy on every call
 *  - clean shutdown
 */
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import { z } from "zod";
import { isToolAllowed, type ToolPolicy } from "../security/policy.js";
import type { AuditEventInput } from "../security/audit.js";
import { SAFE_BASE_ENV_KEYS, interpolateEnv } from "../security/secrets.js";

export const ServerConfigSchema = z.object({
  id: z.string().min(1),
  enabled: z.boolean().default(false),
  transport: z.enum(["stdio", "memory"]).default("stdio"),
  /** pinned executable; not `npx` */
  command: z.string().optional(),
  args: z.array(z.string()).default([]),
  /** env passthrough: value may reference ${VAR} from process env; only these are passed */
  env: z.record(z.string()).default({}),
  cwd: z.string().optional(),
  /** restrict which agents may use this server; empty = any (still policy-gated) */
  allowedAgentIds: z.array(z.string()).default([]),
  note: z.string().optional(),
});
export type ServerConfig = z.infer<typeof ServerConfigSchema>;

export interface NamespacedTool {
  /** `server.tool` */
  name: string;
  server: string;
  tool: string;
  description: string;
  inputSchema: unknown;
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
}

export interface CallToolResult {
  ok: boolean;
  content?: unknown;
  isError?: boolean;
  error?: string;
}

export type TransportFactory = (cfg: ServerConfig) => Promise<Transport> | Transport;
export type AuditSink = (e: AuditEventInput) => Promise<unknown> | unknown;

function sanitizeId(id: string): string {
  return id.replace(/[^A-Za-z0-9_]/g, "_");
}

export function namespaceTool(server: string, tool: string): string {
  return `${sanitizeId(server)}.${tool}`;
}

/** Minimal safe base + explicitly mapped keys. NO inherit-all. */
export function buildScopedEnv(
  parent: NodeJS.ProcessEnv | Record<string, string | undefined>,
  extra: Record<string, string> = {},
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const k of SAFE_BASE_ENV_KEYS) {
    const v = parent[k];
    if (typeof v === "string") out[k] = v;
  }
  for (const [k, v] of Object.entries(extra)) out[k] = v;
  return out;
}

/** Resolve a server's scoped env, interpolating ${VAR} from `processEnv`. */
export function resolveScopedEnv(cfg: ServerConfig, processEnv: NodeJS.ProcessEnv | Record<string, string | undefined>): Record<string, string> {
  const mapped: Record<string, string> = {};
  for (const [k, v] of Object.entries(cfg.env)) {
    mapped[k] = interpolateEnv(v, processEnv, { required: true });
  }
  return buildScopedEnv(processEnv, mapped);
}

// commands that fetch+run remote/unpinned packages OR spawn arbitrary shells are banned.
// Pinned local entrypoints only. (project hard rule: no `npx -y`; supply-chain.)
const BANNED_COMMANDS = new Set([
  "npx", "npx.cmd", "npx.exe", "pnpx", "pnpx.cmd", "bunx", "bunx.cmd",
  "dlx", "npm", "npm.cmd", "npm.exe", "pnpm", "pnpm.cmd", "yarn", "yarn.cmd", "yarn.exe",
  "sh", "bash", "zsh", "dash", "fish", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe",
]);
const BANNED_ARGS = new Set(["-y", "--yes", "-yes", "--force"]);

function assertSafeCommand(command: string, args: string[]): void {
  const base = command.replace(/\\/g, "/").split("/").pop()!.toLowerCase();
  if (BANNED_COMMANDS.has(base)) throw new Error(`banned spawn command "${command}" (no npx-y / no shell / no package-fetch; use pinned local entrypoint)`);
  for (const a of args) {
    if (BANNED_ARGS.has(a)) throw new Error(`banned arg "${a}" (no auto-confirm/force fetch; pinned local entrypoints only)`);
    if (a.includes("${")) throw new Error(`arg contains \${...}; secrets/vars must go via scoped env, not argv: "${a}"`);
  }
  // npm exec / pnpm dlx / yarn dlx remote-pull
  if (args[0] && (args[0] === "exec" || args[0] === "dlx")) throw new Error(`banned package-fetch invocation "${command} ${args[0]}"`);
}

export function defaultTransportFactory(processEnv: NodeJS.ProcessEnv | Record<string, string | undefined> = process.env): TransportFactory {
  return (cfg) => {
    if (cfg.transport === "memory") throw new Error("memory transport requires an injected TransportFactory");
    if (!cfg.command) throw new Error(`server "${cfg.id}" has no command`);
    // pinned literal args; NO interpolation into argv (secrets must not appear in process list)
    const args = [...cfg.args];
    assertSafeCommand(cfg.command, args);
    return new StdioClientTransport({
      command: cfg.command,
      args,
      env: resolveScopedEnv(cfg, processEnv),
      cwd: cfg.cwd,
      stderr: "pipe",
    });
  };
}

interface Connection {
  cfg: ServerConfig;
  client: Client;
  transport: Transport;
  tools: NamespacedTool[];
}

export class ServerRegistry {
  private connections = new Map<string, Connection>();

  constructor(
    private policy: ToolPolicy,
    private opts: { audit?: AuditSink; processEnv?: NodeJS.ProcessEnv | Record<string, string | undefined> } = {},
  ) {}

  private async audit(e: AuditEventInput): Promise<void> {
    if (this.opts.audit) await this.opts.audit(e);
  }

  async connect(cfgIn: ServerConfig, makeTransport?: TransportFactory): Promise<void> {
    const cfg = ServerConfigSchema.parse(cfgIn);
    if (!cfg.enabled) return;
    const sanitized = sanitizeId(cfg.id);
    if (this.connections.has(sanitized)) throw new Error(`duplicate server id "${cfg.id}" -> canonical "${sanitized}"; refusing to overwrite existing connection`);
    const factory = makeTransport ?? defaultTransportFactory(this.opts.processEnv ?? process.env);
    const transport = await factory(cfg);
    const client = new Client({ name: `mcp-orchestrator/${sanitized}`, version: "0.1.0" }, { capabilities: {} });
    await client.connect(transport);
    const listed = await client.listTools();
    const tools: NamespacedTool[] = (listed.tools ?? []).map((t) => ({
      name: namespaceTool(sanitized, t.name),
      server: sanitized,
      tool: t.name,
      description: t.description ?? "",
      inputSchema: t.inputSchema,
      readOnlyHint: (t.annotations as { readOnlyHint?: boolean } | undefined)?.readOnlyHint,
      destructiveHint: (t.annotations as { destructiveHint?: boolean } | undefined)?.destructiveHint,
    }));
    // no overwrite; re-check just before set
    if (this.connections.has(sanitized)) throw new Error(`server "${sanitized}" already connected`);
    this.connections.set(sanitized, { cfg, client, transport, tools });
    await this.audit({ type: "server.connect", ok: true, server: sanitized, detail: `${tools.length} tools` });
  }

  listTools(): NamespacedTool[] {
    return [...this.connections.values()].flatMap((c) => c.tools);
  }

  listServers(): { id: string; toolCount: number }[] {
    return [...this.connections.keys()].map((id) => ({ id, toolCount: this.connections.get(id)!.tools.length }));
  }

  async callTool(namespaced: string, args: Record<string, unknown> = {}, ctx: { agent: string }): Promise<CallToolResult> {
    const dot = namespaced.indexOf(".");
    if (dot === -1) return { ok: false, error: `tool "${namespaced}" must be namespaced as server.tool` };
    const server = sanitizeId(namespaced.slice(0, dot));
    const tool = namespaced.slice(dot + 1);
    const conn = this.connections.get(server);
    if (!conn) {
      await this.audit({ type: "tool.unknown_server", ok: false, server, tool, agent: ctx.agent });
      return { ok: false, error: `unknown or disabled server "${server}"` };
    }
    const known = conn.tools.some((t) => t.tool === tool);
    if (!known) {
      await this.audit({ type: "tool.unknown", ok: false, server, tool, agent: ctx.agent });
      return { ok: false, error: `unknown tool "${namespaced}"` };
    }
    if (conn.cfg.allowedAgentIds.length > 0 && !conn.cfg.allowedAgentIds.includes(ctx.agent)) {
      await this.audit({ type: "policy.deny.agent", ok: false, server, tool, agent: ctx.agent });
      return { ok: false, error: `agent "${ctx.agent}" not permitted on server "${server}"` };
    }
    if (!isToolAllowed(this.policy, { server, tool, agent: ctx.agent })) {
      await this.audit({ type: "policy.deny", ok: false, server, tool, agent: ctx.agent });
      return { ok: false, error: `tool "${namespaced}" not permitted (denied)` };
    }
    try {
      const res = await conn.client.callTool({ name: tool, arguments: args });
      await this.audit({ type: "tool.call", ok: !res.isError, server, tool, agent: ctx.agent, args });
      return { ok: !res.isError, content: res.content, isError: Boolean(res.isError) };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      await this.audit({ type: "tool.error", ok: false, server, tool, agent: ctx.agent, detail: msg });
      return { ok: false, error: `tool "${namespaced}" failed: ${msg}` };
    }
  }

  async close(): Promise<void> {
    for (const c of this.connections.values()) {
      try {
        await c.client.close();
      } catch {
        /* ignore */
      }
    }
    this.connections.clear();
  }
}
