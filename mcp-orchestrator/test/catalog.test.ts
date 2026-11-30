import { describe, it, expect } from "vitest";
import {
  parseAwesomeMcpServers,
  parseAwesomeLlmApps,
  filterCatalog,
  UTILITY_CATEGORY_ANCHORS,
} from "../src/catalog/parseAwesomeLists.js";

const SAMPLE = `
# Awesome MCP Servers

## Server Implementations

### 🔒 <a name="security"></a>Security

- [acme/vuln-scan](https://github.com/acme/vuln-scan) 🐍 🏠 - Scan apps for OWASP Top 10 vulnerabilities and exposed secrets.
- [acme/os-pin](https://github.com/acme/os-pin) [![badge](https://x/y.svg)](https://z) 📇 ☁️ - Pin tool definitions.
- [acme/not-security](https://github.com/acme/not-security) - Just a helper.

### 📂 <a name="file-systems"></a>File Systems

- [acme/fs](https://github.com/acme/fs) 🦀 🏠 - Read and write files in a sandboxed root.
- [acme/fs-ro](https://github.com/acme/fs-ro) 📇 - Read-only filesystem access.

### 🧠 <a name="knowledge--memory"></a>Knowledge & Memory

- [acme/mem](https://github.com/acme/mem) - Memory store.

### 🎨 <a name="art-and-culture"></a>Art & Culture

- [acme/art](https://github.com/acme/art) - Painting tools.
`;

describe("parseAwesomeMcpServers", () => {
  it("extracts entries with category, anchor, url, description, language, transport", () => {
    const entries = parseAwesomeMcpServers(SAMPLE, "punkpeye/awesome-mcp-servers");
    const vuln = entries.find((e) => e.name === "acme/vuln-scan")!;
    expect(vuln.categoryAnchor).toBe("security");
    expect(vuln.category).toBe("Security");
    expect(vuln.url).toBe("https://github.com/acme/vuln-scan");
    expect(vuln.description).toContain("OWASP");
    expect(vuln.language).toContain("python");
    expect(vuln.transport).toContain("local");
    expect(vuln.source).toBe("punkpeye/awesome-mcp-servers");
    expect(vuln.verified).toBe(false);
    expect(vuln.enabled).toBe(false);
  });

  it("strips badge markdown from description", () => {
    const entries = parseAwesomeMcpServers(SAMPLE, "x");
    const pin = entries.find((e) => e.name === "acme/os-pin")!;
    expect(pin.description).toBe("Pin tool definitions.");
    expect(pin.description).not.toContain("badge");
  });

  it("classifies kinds: cybersecurity vs utility", () => {
    const entries = parseAwesomeMcpServers(SAMPLE, "x");
    const vuln = entries.find((e) => e.name === "acme/vuln-scan")!;
    expect(vuln.kinds).toContain("cybersecurity");
    const fs = entries.find((e) => e.name === "acme/fs")!;
    expect(fs.kinds).toContain("utility");
    const art = entries.find((e) => e.name === "acme/art")!;
    expect(art.kinds).not.toContain("cybersecurity");
    expect(art.kinds).not.toContain("utility");
  });

  it("exposes utility category anchors", () => {
    expect(UTILITY_CATEGORY_ANCHORS).toContain("file-systems");
    expect(UTILITY_CATEGORY_ANCHORS).toContain("os-automation");
    expect(UTILITY_CATEGORY_ANCHORS).toContain("command-line");
  });
});

describe("filterCatalog", () => {
  it("filters by kind and category", () => {
    const entries = parseAwesomeMcpServers(SAMPLE, "x");
    expect(filterCatalog(entries, { kind: "cybersecurity" }).every((e) => e.kinds.includes("cybersecurity"))).toBe(true);
    expect(filterCatalog(entries, { kind: "utility" }).some((e) => e.name === "acme/fs")).toBe(true);
    expect(filterCatalog(entries, { categoryAnchor: "file-systems" }).length).toBe(2);
    expect(filterCatalog(entries, { query: "secrets" }).some((e) => e.name === "acme/vuln-scan")).toBe(true);
  });
});

describe("parseAwesomeLlmApps", () => {
  it("produces a catalog source tagged shubhamsaboo/awesome-llm-apps", () => {
    const entries = parseAwesomeLlmApps(SAMPLE, "Shubhamsaboo/awesome-llm-apps");
    expect(entries.every((e) => e.source === "Shubhamsaboo/awesome-llm-apps")).toBe(true);
  });
});
