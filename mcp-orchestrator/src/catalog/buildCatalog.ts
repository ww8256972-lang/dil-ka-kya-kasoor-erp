/**
 * Build catalog.json from the cloned awesome lists. Read-only. Safe-by-default.
 */
import { readFileSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import { join, dirname } from "node:path";
import {
  parseAwesomeMcpServers,
  parseAwesomeLlmApps,
  scanLlmAppsDir,
  type CatalogEntry,
} from "./parseAwesomeLists.js";

function readIfExists(p: string): string {
  try {
    return existsSync(p) ? readFileSync(p, "utf8") : "";
  } catch {
    return "";
  }
}

export function buildCatalog(opts: {
  awesomeMcpServersDir: string;
  awesomeLlmAppsDir: string;
}): CatalogEntry[] {
  const entries: CatalogEntry[] = [];
  const mcpReadme = readIfExists(join(opts.awesomeMcpServersDir, "README.md"));
  entries.push(...parseAwesomeMcpServers(mcpReadme, "punkpeye/awesome-mcp-servers"));
  const llmReadme = readIfExists(join(opts.awesomeLlmAppsDir, "README.md"));
  entries.push(...parseAwesomeLlmApps(llmReadme, "Shubhamsaboo/awesome-llm-apps"));
  // real local app directories in Awesome-LLM-Apps (HTML-table listed, not markdown links)
  entries.push(...scanLlmAppsDir(opts.awesomeLlmAppsDir, "Shubhamsaboo/awesome-llm-apps"));
  // dedupe by source+url (README list + filesystem scan can overlap)
  const seen = new Set<string>();
  return entries.filter((e) => {
    const k = `${e.source}::${e.url}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

function main(): void {
  const root = process.cwd();
  const mcp = process.env.MCP_ORCHESTRATOR_AWESOME_MCP_SERVERS_DIR ?? join(root, "..", "third_party", "awesome-mcp-servers");
  const llm = process.env.MCP_ORCHESTRATOR_AWESOME_LLM_APPS_DIR ?? join(root, "..", "third_party", "awesome-llm-apps");
  const out = join(root, "catalog.json");
  const entries = buildCatalog({ awesomeMcpServersDir: mcp, awesomeLlmAppsDir: llm });
  mkdirSync(dirname(out), { recursive: true });
  writeFileSync(out, JSON.stringify({ generatedAt: new Date().toISOString(), count: entries.length, entries }, null, 2));
  const cyber = entries.filter((e) => e.kinds.includes("cybersecurity")).length;
  const util = entries.filter((e) => e.kinds.includes("utility")).length;
  console.log(`catalog: ${entries.length} entries (${cyber} cybersecurity, ${util} utility) -> ${out}`);
}

// run as CLI
if (import.meta.url === `file://${process.argv[1]}`) main();
