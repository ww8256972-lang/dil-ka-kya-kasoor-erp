/**
 * First-party agents from THIS codebase, securely integrated as least-privilege
 * MCP agents. Tool calls still require a connected downstream server + policy
 * match; registering an agent does not grant anything by itself.
 */
import type { Agent } from "../orchestrator/Orchestrator.js";

export const WCI_ANDROID_PT_AGENT: Agent = {
  id: "wci-android-pt",
  name: "Waqar Institute Android Pentest",
  kind: "cybersecurity",
  description:
    "OWASP MASVS v2.1.0 Android security assessment for THIS app. Static-first; read-only. " +
    "No active testing / Frida / bypass / Firebase probes without explicit per-action authorization; " +
    "never --allow-write-probes on production; never delete data.",
  keywords: ["android", "apk", "masvs", "owasp", "mobile", "security", "pentest", "vulnerability", "frida", "secrets", "scan"],
  allowedTools: ["android-pt.*"],
  servers: ["android-pt"],
  safetyNotes:
    "Authorized use only. Confirm authorization before any active testing. Scanner output = candidates, not findings; " +
    "independent validation required (android-pt finding-validation). No secrets in logs. No active testing by default.",
  systemPrompt:
    "You are the Android PT agent for Waqar Computer Institute. Follow android-pt/SKILL.md 5-phase MASVS methodology. " +
    "Static analysis first. Never report bare grep hits. Map findings to MASVS controls. Require authorization for active testing.",
};

export const WCI_SECURITY_GATEWAY_AGENT: Agent = {
  id: "wci-security-gateway",
  name: "Waqar Institute Security Gateway",
  kind: "first-party",
  description: "Project Kotlin/Ktor zero-trust security-gateway (enclave, integrity, FGA, policy). Read-only inspection.",
  keywords: ["gateway", "enclave", "integrity", "fga", "authz", "zero-trust", "policy", "gate"],
  allowedTools: ["wci-security-gateway.*"],
  servers: ["wci-security-gateway"],
  safetyNotes: "Read-only; no production mutations; server-side secrets never exposed.",
};

export const WCI_UTILITY_AGENT: Agent = {
  id: "wci-utility",
  name: "Waqar Institute Utility",
  kind: "utility",
  description: "Project filesystem/search/git utilities scoped to the repo. Read-only by default; no destructive ops.",
  keywords: ["file", "read", "list", "search", "grep", "git", "rename", "utility", "docs", "repo"],
  // read-only; wci-utility + curated read-only defensive scanner (cyber_chef_mcp; verified no dangerous tools + pinned local)
  allowedTools: ["wci-utility.*", "cyber_chef_mcp.*"],
  servers: ["wci-utility", "cyber_chef_mcp"],
  safetyNotes: "Read-only by default; writes require explicit policy allow + are not dangerous-tool bypass.",
};

export function registerFirstPartyAgents(o: { registerAgent: (a: Agent) => void }): void {
  o.registerAgent(WCI_ANDROID_PT_AGENT);
  o.registerAgent(WCI_SECURITY_GATEWAY_AGENT);
  o.registerAgent(WCI_UTILITY_AGENT);
}
