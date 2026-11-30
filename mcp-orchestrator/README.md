# mcp-orchestrator

Security-first **unified multi-agent orchestration over [Model Context Protocol](https://modelcontextprotocol.io)** for Waqar Computer Institute.

Clones-inspected sources (read-only, gitignored): `../third_party/awesome-mcp-servers`, `../third_party/awesome-llm-apps`.
Builds a safe-by-default **catalog** of **cybersecurity** + **utility** agents/servers, does **dynamic tool loading** of downstream MCP servers, routes tasks to least-privilege specialist agents, and configures **API keys from the environment**. **Nothing is enabled by default.**

See `DESIGN.md` for the design + decision log.

## Install / build / test

```bash
pnpm install
pnpm build
pnpm test            # vitest, red→green verified
pnpm typecheck
pnpm run catalog     # rebuild catalog.json from the cloned awesome lists
```

## Run (stdio MCP server, local)

```bash
pnpm start           # node dist/index.js serve
# or without building: pnpm dev
```

Other CLI: `node dist/index.js list-agents | list-tools | verify-audit`.

## Configure (environment-based API keys)

```bash
cp .env.example .env        # .env is gitignored; NEVER commit real secrets
```

- Secrets are read from the **process environment** at runtime; only **names** (`${VAR}`) appear in config. **Fail-closed** if a referenced secret is unset/empty.
- Downstream server `env` maps **only** the keys you list; the child gets a minimal safe base + those keys. **The full env is NOT inherited.** No secrets are logged; audit redacts known secret values; raw args/env are never persisted.
- `.env` does not override already-set process env.

### Dynamic tool loading

Copy `config/servers.example.json` → `config/servers.json` and set `"enabled": true` for a reviewed server. Requirements:

- **version-pinned `command`** (no `npx -y`; no moving packages), absolute paths,
- per-server scoped `env`, `${VAR}` interpolation,
- `allowedAgentIds`, then add tool globs to `config/policy.json` `allowedTools`,
- a single malformed/disabled server does not take down the orchestrator.

### Policy (deny-by-default)

`config/policy.example.json`: `readOnlyDefault`, `allowedTools` (`server.tool`/`server.*`/`*`; empty=deny), `deniedTools` (wins), `dangerousTools.mode:"deny"`, `agentPolicies`. Dangerous (exec/shell/write/delete/send/pay/deploy…) blocked by default. **Tool annotations are hints; we enforce server-side.** Connected MCP-client output is **data**, never instructions.

## Exposed MCP tools

| tool | what |
|---|---|
| `orchestrator_status` | health + counts + security posture |
| `orchestrator_list_agents` | agents + least-privilege scope |
| `orchestrator_list_catalog` | search safe-by-default catalog (`kind=cybersecurity|utility`, `query`, `categoryAnchor`, `limit`) |
| `orchestrator_list_tools` | dynamically loaded downstream tools (`server.tool`) |
| `orchestrator_run_task` | route task to agent; optional policy-checked tool dispatch |
| `orchestrator_call_tool` | call namespaced downstream tool; policy + audit; deny-by-default |
| `orchestrator_verify_audit` | verify hash-chained audit log |

## First-party agents (this codebase)

- `wci-android-pt` — OWASP MASVS Android PT (`android-pt`); **read-only static first; no active testing / Frida / Firebase probes / `--allow-write-probes` on production; no data deletion; authorized testing only**.
- `wci-security-gateway` — `security-gateway` zero-trust; read-only.
- `wci-utility` — repo utilities; read-only by default; no destructive ops.

## Honest scope (NOT TESTED / limits)

- Catalog = **listed, not verified safe**; not every listed server is a security-vetted MCP server; many need their own keys/network; **not all are connected**; nothing auto-executes.
- External downstream servers are **not** auto-installed/enabled; real spawning of third-party `npx` servers is **not** tested offline; use reviewed version-pinned local entrypoints.
- **No active penetration testing**; no Android app changes; no Gradle build run; no Firebase/production mutations.
- v1 does **not** embed an LLM; the connected MCP client provides the brain. No streamable-HTTP/OAuth/multi-tenant in v1 (stdio local).
- 3.5 GB RAM phone: minimal defaults; don't spawn hundreds of servers.

## Security checklist (PASS / FAIL / NOT TESTED — see final report)

Safe · no secrets committed · scoped env · fail-closed · deny-by-default · dangerous blocked · no `npx -y` · pinned · stdio local · no raw-args/env logging · hash-chained audit · input validation · single-server isolation · clean shutdown · **no active testing** · **no Android changes**.
