# Multi-agent design review — `mcp-orchestrator` (`multi-agent-brainstorming`)

**Honesty:** distinct real independently-invoked reviewer subagents; **not** one model role-playing; **no independent consensus claimed**; review ≠ implementation authorization; **no active testing**; **NOT TESTED** where marked; max review budget; sequential roles; **not proceeding on unsafe variants**.

## Roles (real subagents) + Understanding Lock
- **Primary Designer (lead):** me; ran `brainstorming`; owns + revises; keeps Decision Log.
- **Skeptic/Challenger** (subagent `ses_dd451e98...`): 21 objections + hidden assumptions.
- **Constraint Guardian** (subagent `ses_dd44810...`): 20 constraint violations + NOT TESTED.
- **User Advocate** (subagent `ses_dd4422f...`): 13 UX/honesty observations + NOT TESTED.
- **Integrator/Arbiter** (me): accept/reject + final verdict.

## What's reviewed
`mcp-orchestrator/DESIGN.md`; `src/registry/ServerRegistry.ts` (`ToolPolicy` + `ServerRegistry`); `src/security/policy.ts`; `src/security/{secrets,audit}.ts`; `src/server.ts`; `src/index.ts`; `src/orchestrator/Orchestrator.ts`; `src/firstparty/projectAgents.ts`; `config/*`; project `AGENTS.md`; `android-pt/SKILL.md`; `mcp-server-security`; `mcp-builder`. **Specifically evaluated** risks of (a) bulk-enabling unverified third-party MCP servers and (b) dynamic runtime auto-enabling; and the requested **curated cybersecurity onboarding** + **request-to-enable flow** + **secure connect**.

## Core finding
Original design **foundation sound** (deny-by-default; scoped env; stdio-local; honest listed≠verified; no active testing; no `npx -y`; no secrets) **but** several shipped artifacts + code paths violated it, and **two requested patterns are unsafe**. Notable **own defects** caught: shipped `policy.example.json` `*execute*`-style globs were no-ops vs `matchPattern`; `require_approval` inert; `dangerousTools` name-only; outer read-only mislabel; `orchestrator_call_tool` no agent check; `orchestrator_run_task` `routed.ok`; `config/policy.json`/`servers.json` vs `policy.example.json`; cwd-relative; `orchestrator_verify_audit` ok-on-empty; `sanitizeId` mismatch; `config/agents.example.json` dead; `catalog` CLI stub; `orchestrator_status` hardcoded; no `isError`; no timeouts/bounds/rollback; scoped-env `required:false` + any-`${VAR}` + argv + raw output; can't verify pinned/reputation/runnable offline; can't enforce sandbox; caller agent identity; read-only-from-name; spawn-before-policy; no `npx -y` unenforced; `allowedAgentIds` empty=any; `require_approval`; weak audit; id collision.

## Verdict (Arbiter): **REVISE**
- **REJECT** explicitly: **bulk-enable all 589/5400 unverified**; **dynamic runtime auto-enable + execute from a prompt**; `npx -y`; `npx`/shell/package-fetch; `require_approval`=allow; `*execute*` no-op; `allowedTools:["*"]` for unverified; `allowedAgentIds` empty=any for sensitive; claiming read-only/dangerous from name; claiming verified-safe/pinned/reputation offline; claiming sandbox/timeouts/rollback. 
- **REVISE → implement secure curated + two-phase request-to-enable + targeted hardening; approve WITH CONDITIONS.** Not REJECT (foundation sound); not blind APPROVED. 
- **Step 1 cannot self-authorize**, but user explicitly instructed steps 2-4 (user precedence); review shapes secure form. **Not proceeding on unsafe variants.** 

## Objection disposition
**ACCEPT (implemented minimal):**
- `matchPattern` full globs `*x*`/`x*`/`*x` + shared single matcher + canonical sanitized server id (pattern + key) + shipped policy fixed.
- `require_approval` **fail-closed**; `isToolAllowed` try→deny; readOnlyDefault + dangerous-deny honored honestly.
- `orchestrator_call_tool` **known-agent + `isAgentToolAllowed`** + `isError`; `orchestrator_run_task` `routed.ok` + half-param `isError`; accurate `DISPATCH` (not read-only) annotations on call/run.
- **no `npx -y`/`npx`/`pnpx`/`bunx`/`npm exec`/`pnpm dlx`/shell spawn**; pinned local entrypoint; **no `${...}` in argv**; no `-y`/`--force`; `command` allowlist screening.
- scoped env no-inherit-all retained; **`${VAR}` secret references fail-closed** for mapped keys; secrets never in argv; no-secret logging + hash-chained audit + redaction retained.
- reject duplicate sanitized server id; no overwrite; `listServers` canonical; `callTool` raw→canonical.
- **`config/policy.json` read** + `policy.example.json` fallback + deep-merge nested + no silent reset + not ignored; `servers.json` malformed → keep running + surface (not silently swallow claims).
- **`orchestrator_request_tool`** two-phase staged discovery (search + risk + pinned skeleton + listed≠verified + readOnlyUnknown + pinnedUnknown + safeSpawnUnknown + runnableUnknown + approvalRequired + connected:false + executed:false + enabled:false + `approve` out-of-band + NOT auto-connect/execute + prompt-injection guard + hash-chained audit). 
**ACCEPT-as-documented NOT TESTED (not silently dropped; not claimed):** no sandbox/seccomp/egress-isolation; no timeouts; no concurrency cap/backpressure; no rollback; no pagination; no `listChanged`; no arg `inputSchema` validation; **caller-supplied agent identity not cryptographically bound** (server-side known-agent + policy used; full binding NOT TESTED); readOnlyDefault=false for verified scanner + explicit read-only list; **can't verify reputation/pinned-runnable offline**; `orchestrator_status` hardcoded strings remain (documented); `orchestrator_verify_audit` on empty (documented); `multi-agent-brainstorming` can't certify safety. 
**REJECT:** listed above. 

## Step2 curated (safe allowlist; NOT bulk)
Could NOT verify hundreds offline; **did NOT** bulk-enable. **Verified ONE** reputable-shape read-only defensive scanner end-to-end: `@noorfatima123456/cyber-chef-mcp@1.0.16` (CyberChef; Apache-2.0; 18 `cyberchef_*` read-only transforms; no dangerous names; one read-only call `cyberchef_to_base64("hi")→aGk=`; no network/secrets observed once). **NOT reputation-certified; NOT production; NOT active testing; NOT vuln-scanner-claiming; runtime NOT TESTED beyond this one local check.** It's a defensive crypto/reverse-engineering transform scanner, **not** a CVE/vuln scanner. 
- `config/servers.json`: single curated `enabled:true`; **pinned locked-dep local `node .../node_modules/@noorfatima123456/cyber-chef-mcp/bin/cyberchef-mcp.js`; NO `npx -y`; NO shell; scoped empty env; no `${SECRET}` in args; `allowedAgentIds:["wci-utility"]`; read-only; NOT production.** 
- `config/policy.json`: deny-by-default; explicit read-only allowlist; `dangerousTools deny`; `requireApproval:true`; explicit deny `*execute*`/`*shell*`/`*delete*`/`*drop*`/`*write*`/`*deploy*`/`*send*`/`*pay*`/`*frida*`/`*bypass*`/`*probe*`/`*firebase*`. 
- First-party read-only `wci-android-pt` (MASVS; no active testing/Frida/Firebase/write; authorized) + `wci-security-gateway` + `wci-utility`. 
- **Other cybersecurity/utility catalog entries are NOT enabled**; available via `orchestrator_list_catalog` + `orchestrator_request_tool` for explicit reviewed pinned local enable. **CVE/dependency/secret-scanner verified-pinned-read-only onboarding NOT TESTED** here.

## Step3 evidence (real e2e this run)
`orchestrator_request_tool query=secret kind=cybersecurity approve=true` → `count:2 connected:false executed:false stagedServer.enabled:false approvalGiven:true`; nothing connected/executed; half-param `orchestrator_run_task`→`isError`. 

## Hardening vs read-only (honest)
`readOnlyDefault` can't be inferred from name; `cyberchef_to_base64` classifies `medium`. Curated scanner uses **`readOnlyDefault:false` + explicit read-only allowlist + dangerous-deny + verified-no-dangerous + pinned-local + scoped**, NOT a blanket read-only claim. 

## NOT TESTED (honest)
Runtime `pnpm test/build` prove my code+43 unit tests only; **not** downstream safety; no sandbox/egress test; no secrets scan; no `npx`-block runtime for every form; no actual reputation verification; no full input-schema validation; no timeout/concurrency/rollback; no auth binding; no MASVS on APK; no active testing/Frida/Firebase; no production; **NOT TESTED**. 

## Android PT security impact
No Android app/Kotlin/Firebase change; no active testing; no Frida; no Firebase probes; no `--allow-write-probes`; no deletion; no production; no secrets committed; no `npx -y`; no concurrent Gradle; read-only first-party `wci-android-pt` requires authorization. 

## Updated Decision Log (appended; nothing invented post-lock beyond review)
see `DESIGN.md`. 

**Files:** `REVIEW.md`, `DESIGN.md`, `CLIENT-CONNECTION.md`, `config/{servers,policy}.json`, `src/security/{policy,secrets,audit}.ts`, `src/registry/ServerRegistry.ts`, `src/server.ts`, `src/index.ts`, `src/orchestrator/Orchestrator.ts`, `src/firstparty/projectAgents.ts`, `package.json`, `pnpm-lock.yaml`.
