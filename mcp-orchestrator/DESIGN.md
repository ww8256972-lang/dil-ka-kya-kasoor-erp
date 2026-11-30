# mcp-orchestrator — Design + Decision Log

(Handoff per the loaded `brainstorming` skill.)

## Understanding summary

- **What:** standalone, security-first **multi-agent orchestration** module over **Model Context Protocol**.
- **Catalog:** normalized safe-by-default index built from cloned `punkpeye/awesome-mcp-servers` + `Shubhamsaboo/awesome-llm-apps`, filtered to **cybersecurity** + **utility** entries.
- **Dynamic tool loading:** runtime connects downstream MCP servers, discovers `tools/list`, namespaces `server.tool`, routes `tools/call`, enforces policy. **Nothing enabled by default.**
- **Multi-agent:** specialist `Agent`s (cybersecurity + utility + this project's first-party agents) behind a supervisor keyword router; per-agent least-privilege allowlists.
- **Env-based API keys:** `.env` + process env, `${VAR}` interpolation, per-server **scoped env** (no inherit-all), **fail-closed**, **no secret logging**.
- **Securely integrate into existing codebase:** new top-level `mcp-orchestrator/`; does NOT modify Android/Kotlin/Firebase; first-party agents reference `android-pt`, `security-gateway`, utilities read-only.

## Non-functional requirements (chosen; correct me)

- **Security/privacy:** deny-by-default; explicit deny wins; read-only default; dangerous tools blocked; stdio local; no network in v1; pinned entrypoints; **no `npx -y`**; scoped env; audit hash-chain; input validation (zod); no raw args/env/secret logging. **No active pentesting / Frida / Firebase probes / production writes** (project hard rules). 
- **Performance/scale:** minimal; nothing spawned by default; phone = 3.5 GB RAM; bounded steps; no autonomous LLM tool-loop in v1. 
- **Reliability:** bounded; timeouts; structured errors; a single bad server doesn't take down the orchestrator; clean shutdown. 
- **Honesty:** catalog "listed" ≠ "verified"; scanner output = candidates; no fabricated verification; NOT TESTED marks. 
- **Maintenance:** standalone pnpm TS; official `@modelcontextprotocol/sdk`; no changes to existing builds.

## Explicit non-goals (YAGNI)

- Not shipping/patching/cloning every listed external server; not auto-wiring "everything".
- Not embedding an LLM / not holding LLM keys in v1 (connected MCP client is the brain).
- Not multi-tenant / not streamable-HTTP+OAuth in v1 (stdio local; HTTP would require TLS+auth).
- Not touching Android app code / Gradle; not running any active testing; not scanning an APK here.

## Approaches considered

1. **Standalone TS pnpm MCP server + MCP client multiplexer + policy + audit (CHOSEN).** Cleanest secure boundary; reuses official SDK; doesn't entangle Android/Kotlin builds. 
2. Kotlin module inside `security-gateway`. *Rejected for v1* (entangles Ktor build; MCP ecosystem strongest in TS; YAGNI). Noted as future.
3. Python module. *Rejected* (repo already has Node/Firebase; pnpm chosen for new Node projects).

## Decision log

| Decision | Alternatives | Why |
|---|---|---|
| TS + `@modelcontextprotocol/sdk` v1 (`1.32.2`), `registerTool`, zod | Python FastMCP; Kotlin; raw JSON-RPC | official, typed, matches repo Node; version-pinned |
| pnpm (new project); `functions/` stays npm | npm everywhere | project rule; supply-chain checks |
| stdio transport default | streamable HTTP+OAuth | local-first safe; no network surface in v1 |
| deny-by-default `ToolPolicy`, explicit deny wins, read-only default, dangerous block | allow-all; tool-annotation-only | mcp-server-security; can't trust server hints |
| per-server **scoped env** + `${VAR}` + fail-closed | inherit `os.environ`; secrets in config | reference `multi_mcp_agent_router` leaks ALL env; mcp-server-security |
| no `npx -y`; pinned local entrypoints | `npx -y pkg` | supply-chain; reference uses it unsafely |
| hash-chained append-only audit + redaction; no raw args/env | plain logs | tamper-evidence; secret safety |
| **catalog listed ≠ verified; nothing enabled** | auto-enable listed | honesty + security + RAM |
| v1 does NOT embed LLM; connected client is brain | hardcode Anthropic/OpenAI + keys | scope; no forced vendor; honesty |
| parse MCP list markdown + scan LLM-Apps filesystem + dedupe | README-only | real apps in HTML tables/local dirs |
| first-party agents read-only; android-pt authorized-only | auto active testing | project hard rules |
| ignore `npx`-in-reference; not copy `os.environ` merge | copy reference | security |

## Android PT security impact (this task)

This task does **not** modify the Android app or any Android security code. The new module is server-side Node/TS. It adds no secrets to the repo, no Android `BuildConfig`, no `npx -y`, no active testing, no production changes. The `wci-android-pt` agent re-exposes existing read-only static scanning + requires explicit per-action authorization; it does not weaken existing app protections (cert pinning, App Check, Play Integrity, Firebase rules untouched). See `README.md` checklist + final report for PASS/FAIL/NOT TESTED.

## Files

`src/index.ts` CLI+stdio · `src/server.ts` MCP tools · `src/orchestrator/Orchestrator.ts` · `src/registry/ServerRegistry.ts` · `src/security/{policy,audit,secrets}.ts` · `src/catalog/{parseAwesomeLists,buildCatalog}.ts` · `src/firstparty/projectAgents.ts` · `config/*.example.json` · `test/*.test.ts`.

## Multi-agent review + hardening (multi-agent-brainstorming; REVIEW.md)

Step-1 review run with REAL reviewer subagents (Skeptic/Challenger, Constraint Guardian, User Advocate; no independent consensus; NOT TESTED; no active testing). **Arbiter verdict REVISE** (not blind approve; not reject): foundation sound BUT shipped artifacts/code paths violated safe-by-default; **REJECT** bulk-enable-unverified + dynamic runtime auto-enable+execute + `npx -y` + shell/fetch + `require_approval`=allow + name-only read-only + `allowedAgentIds` empty=any + listed≠verified-claims + sandbox/timeout/rollback claims. **APPROVED WITH CONDITIONS** secure curated + two-phase request-to-enable. User precedence: steps 2-4 instructed; unsafe variants not proceeded.

### Hardening implemented (minimal; tests still green + added)
- shared `matchPattern` full globs; canonical sanitized server id (key+pattern+agent+policy); reject dup/no overwrite; `listServers` canonical; `callTool` raw→canonical.
- `require_approval` fail-closed; `isToolAllowed` try→deny; readOnlyDefault+dangerous-deny honestly applied.
- `orchestrator_call_tool` known-agent + `isAgentToolAllowed` + `isError`; `orchestrator_run_task` `routed.ok` + half-param `isError`; accurate `DISPATCH` not read-only.
- no `npx -y`/`npx`/`pnpx`/`bunx`/`npm exec`/`pnpm dlx`/shell spawn; pinned local; no `${...}` in argv; no `-y/--force`; command screening.
- scoped env no inherit-all retained; `${VAR}` secret references **fail-closed**; secrets not in argv; no-secret logging + hash-chained audit + redaction.
- `config/policy.json` read + example fallback + deep-merge + no silent reset; not ignore; `servers.json` malformed kept-running + surfaced.

### Step2 curated (NOT bulk; verified one; NOT reputation-certified; runtime NOT TESTED)
`config/servers.json`: single `enabled:true` `cyber-chef-mcp` -> pinned locked `@noorfatima123456/cyber-chef-mcp@1.0.16` local bin; no npx-y; no shell; scoped empty env; read-only; `allowedAgentIds:["wci-utility"]`. `config/policy.json` deny-default + explicit read-only allowlist + dangerous-deny + explicit deny. First-party read-only agents. **`readOnlyDefault:false` + explicit read-only list** (read-only can't be name-inferred). Only one verified locally; **CVE/dependency/secret-scanner verified-pinned-read-only NOT TESTED**. wci-utility extended with `cyber_chef_mcp` read-only.

### Step3 `orchestrator_request_tool`
search 5400 + risk + staged skeleton + listed-not-verified + readOnlyUnknown + pinnedUnknown + safeSpawnUnknown + runnableUnknown + approvalRequired + `approve` out-of-band + connected:false + executed:false + enabled:false + never auto-connect/execute + prompt-injection + audit.

### Step4
`CLIENT-CONNECTION.md` stdio snippet pinned `node dist/index.js serve` + scoped env + no-secret + `pnpm install/build` + `pnpm run catalog`. `catalog` CLI stub NOT used. 

### Step5
`pnpm typecheck`+`pnpm test`+`pnpm build`+stdio e2e (see REVIEW + final report). 
