# Connect `mcp-orchestrator` to your main MCP client (stdio)

1. `pnpm install && pnpm build` in `mcp-orchestrator/`, and `pnpm run catalog` once (reads cloned `../third_party/...`).
2. Curated `config/servers.json` + `config/policy.json` are committed; **nothing extra is auto-enabled**; `config/servers.json` uses a **pinned local** `node .../node_modules/@noorfatima123456/cyber-chef-mcp/bin/cyberchef-mcp.js`, no `npx -y`, no shell, scoped empty env. Run `pnpm install` to restore pinned local packages. On this machine `node` = `/data/user/0/ai.antigem/files/usr/bin/node` (use your `which node`).
3. **No secrets in this file.** Provide any downstream key via your MCP client's `env` or a gitignored `.env` (mcp-orchestrator loads `cwd/.env`, process env wins, fail-closed; scoped per-server; never logged). `.env`, `.env.*` are gitignored; only `.env.example` committed.
4. Runs **stdio local; no network** in v1. Requires no active pentesting/Frida/Firebase/production writes; read-only; deny-by-default; **no `npx -y`.**

## Ready-to-use snippet (Claude Desktop / Cursor / generic MCP client `mcpServers`)

Replace `/ABS/PATH/TO/mcp-orchestrator` and `node` path. Adjust `cwd`. `${VAR}` placeholders are **not** secrets in committed config — inject real values from your client env, or use gitignored `.env`. **Do not commit secrets.**

```json
{
  "mcpServers": {
    "mcp-orchestrator": {
      "command": "/data/user/0/ai.antigem/files/usr/bin/node",
      "args": [
        "/ABS/PATH/TO/mcp-orchestrator/dist/index.js",
        "serve"
      ],
      "cwd": "/ABS/PATH/TO/mcp-orchestrator",
      "env": {
        "MCP_ORCHESTRATOR_TRANSPORT": "stdio",
        "MCP_ORCHESTRATOR_CONFIG_DIR": "/ABS/PATH/TO/mcp-orchestrator/config",
        "MCP_ORCHESTRATOR_POLICY_FILE": "/ABS/PATH/TO/mcp-orchestrator/config/policy.json",
        "MCP_ORCHESTRATOR_AUDIT_LOG": "/ABS/PATH/TO/mcp-orchestrator/audit/audit.log.jsonl",
        "MCP_ORCHESTRATOR_AWESOME_MCP_SERVERS_DIR": "/ABS/PATH/TO/third_party/awesome-mcp-servers",
        "MCP_ORCHESTRATOR_AWESOME_LLM_APPS_DIR": "/ABS/PATH/TO/third_party/awesome-llm-apps"
      }
    }
  }
}
```

### Optional downstream-secret placeholders (only if you enable a reviewed server that needs a key)

Keep these OUT of committed files; set in your MCP client `env` or gitignored `.env`, and reference ONLY inside a reviewed `config/servers.json` entry's scoped `env`, which is passed **only** to that child (no inherit-all; no `${SECRET}` in `args`; no `npx -y`; pinned local; read-only allowlist; `allowedAgentIds`):

```json
{
  "mcpServers": {
    "mcp-orchestrator": {
      "command": "node",
      "args": ["/ABS/PATH/TO/mcp-orchestrator/dist/index.js", "serve"],
      "cwd": "/ABS/PATH/TO/mcp-orchestrator",
      "env": {
        "MCP_ORCHESTRATOR_CONFIG_DIR": "/ABS/PATH/TO/mcp-orchestrator/config"
      }
    }
  }
}
```

e.g. a scoped `config/servers.json` entry would use `"env": { "GITHUB_TOKEN": "${GITHUB_TOKEN}" }` **and** `"allowedAgentIds": ["wci-android-pt"]` + explicit read-only `policy.json allowedTools`; set `GITHUB_TOKEN` in your client env. The curated default scanner needs **no** secret.

## Tools exposed

`orchestrator_status`, `orchestrator_list_agents`, `orchestrator_list_catalog`, `orchestrator_list_tools`, `orchestrator_run_task`, `orchestrator_call_tool`, `orchestrator_request_tool`, `orchestrator_verify_audit`.

Note: `orchestrator_call_tool` now requires a **known agent** + `isAgentToolAllowed` + policy; use `agent: "wci-utility"` for the curated scanner; output `isError` on deny/failure; `orchestrator_request_tool` **never auto-connects/executes**. CLI: `node dist/index.js serve|list-agents|list-tools|verify-audit`; `pnpm run catalog`. **Not** `node dist/index.js catalog` (stub).
