/**
 * Parse the cloned Awesome lists into a normalized, safe-by-default catalog.
 *
 * Honesty: an entry here means "someone listed this upstream", NOT verified
 * safe. `verified:false`, `enabled:false`. Nothing is auto-executed.
 */

export type CatalogKind = "cybersecurity" | "utility";

export interface CatalogEntry {
  name: string;
  url: string;
  description: string;
  category: string;
  categoryAnchor: string;
  source: string;
  /** e.g. python|typescript|rust|java|go|unknown */
  language: string[];
  /** e.g. local|cloud|official */
  transport: string[];
  kinds: CatalogKind[];
  /** OS hints from icons */
  platforms: string[];
  verified: boolean;
  enabled: boolean;
}

/** Category anchors we treat as general-purpose utilities. */
export const UTILITY_CATEGORY_ANCHORS = [
  "os-automation",
  "command-line",
  "file-systems",
  "other-tools-and-integrations",
  "code-execution",
  "system-automation",
  "developer-tools",
  "version-control",
  "knowledge--memory",
  "search",
  "databases",
  "monitoring",
  "workplace-and-productivity",
  "translation-services",
  "text-to-speech",
  "speech-to-text",
  "multimedia-process",
  "data-visualization",
  "data-science-tools",
  "data-platforms",
  "embedded-system",
  "communication",
  "identity",
  "cryptography",
] as const;

const CYBERSEC_CATEGORY_ANCHORS = new Set(["security", "firewall", "sandbox"]);

const CYBERSEC_KEYWORDS = [
  "security",
  "pentest",
  "penetration",
  "exploit",
  "threat",
  "malware",
  "forensic",
  "osint",
  "secret",
  "credential",
  "cve",
  "owasp",
  "firewall",
  "injection",
  "xss",
  "sqli",
  "kerberos",
  "sandbox",
  "compliance",
  "scanner",
  "scan",
  "hardening",
  "detection",
  "phishing",
  "ransomware",
  "sast",
  "dast",
  "zero-trust",
  "least-privilege",
  "red-team",
  "blue-team",
  "incident",
  "breach",
  "prompt-injection",
];

// prefix keywords: match at word start without requiring trailing boundary
const CYBERSEC_PREFIX_KEYWORDS = ["vulnerab", "cryptograph", "masvs"];

const LANG_ICONS: Record<string, string> = {
  "🐍": "python",
  "📇": "typescript",
  "🦀": "rust",
  "☕": "java",
  "🏎️": "go",
  "🎖️": "official",
  "🌊": "other",
};
const TRANSPORT_ICONS: Record<string, string> = { "🏠": "local", "☁️": "cloud", "🎖️": "official" };
const PLATFORM_ICONS: Record<string, string> = { "🍎": "macos", "🪟": "windows", "🐧": "linux" };

const HEADING_RE = /^#{2,4}\s+(.*)$/;
const ANCHOR_RE = /<a\s+name="([^"]+)"\s*><\/a>/i;
const ENTRY_RE = /^[-*]\s+\[([^\]]+)\]\(([^)\s]+)(?:\s+"[^"]*")?\)/;
const BADGE_RE = /\[!\[[^\]]*\]\([^)]*\)\]\([^)]*\)/g;

function stripEmojis(s: string): string {
  return s
    .replace(ANCHOR_RE, "")
    .replace(/[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}\u{FE0F}\u{200D}]/gu, "")
    .trim();
}

function parseEntryLine(line: string, category: string, categoryAnchor: string, source: string): CatalogEntry | null {
  const m = ENTRY_RE.exec(line.trim());
  if (!m) return null;
  const name = m[1]!.trim();
  const url = m[2]!.trim();
  if (name === "" || url === "") return null;
  if (url.startsWith("#")) return null; // skip table-of-contents anchor links

  let rest = line.trim().slice(m[0].length).replace(BADGE_RE, " ").trim();
  // description follows the first " - " separator
  let description = "";
  const sep = rest.indexOf(" - ");
  if (sep !== -1) description = rest.slice(sep + 3).trim();
  else description = rest.trim();

  const language = Object.entries(LANG_ICONS)
    .filter(([icon]) => line.includes(icon))
    .map(([, v]) => v);
  const transport = Object.entries(TRANSPORT_ICONS)
    .filter(([icon]) => line.includes(icon))
    .map(([, v]) => v);
  const platforms = Object.entries(PLATFORM_ICONS)
    .filter(([icon]) => line.includes(icon))
    .map(([, v]) => v);

  const kinds = classifyKinds(name, description, categoryAnchor, category);

  return {
    name,
    url,
    description,
    category,
    categoryAnchor,
    source,
    language: language.length ? language : ["unknown"],
    transport: transport.length ? transport : ["unknown"],
    platforms,
    kinds,
    verified: false,
    enabled: false,
  };
}

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function wordMatch(hay: string, kw: string): boolean {
  return new RegExp(`\\b${escapeRe(kw)}\\b`, "i").test(hay);
}

function prefixMatch(hay: string, kw: string): boolean {
  return new RegExp(`\\b${escapeRe(kw)}`, "i").test(hay);
}

function classifyKinds(name: string, description: string, anchor: string, category: string): CatalogKind[] {
  const kinds = new Set<CatalogKind>();
  const hay = `${name} ${description} ${category}`;
  const cyber =
    CYBERSEC_CATEGORY_ANCHORS.has(anchor) ||
    CYBERSEC_KEYWORDS.some((k) => wordMatch(hay, k)) ||
    CYBERSEC_PREFIX_KEYWORDS.some((k) => prefixMatch(hay, k));
  if (cyber) kinds.add("cybersecurity");
  if ((UTILITY_CATEGORY_ANCHORS as readonly string[]).includes(anchor)) kinds.add("utility");
  return [...kinds];
}

export function parseAwesomeMcpServers(markdown: string, source: string): CatalogEntry[] {
  return parseMarkdownList(markdown, source);
}

export function parseAwesomeLlmApps(markdown: string, source: string): CatalogEntry[] {
  return parseMarkdownList(markdown, source);
}

function parseMarkdownList(markdown: string, source: string): CatalogEntry[] {
  const entries: CatalogEntry[] = [];
  let category = "";
  let categoryAnchor = "";
  for (const rawLine of markdown.split(/\r?\n/)) {
    const line = rawLine.trimEnd();
    const h = HEADING_RE.exec(line.trim());
    if (h) {
      const headingText = h[1]!;
      const a = ANCHOR_RE.exec(headingText);
      categoryAnchor = a ? a[1]! : slugify(stripEmojis(headingText));
      category = stripEmojis(headingText).trim();
      continue;
    }
    const e = parseEntryLine(line, category, categoryAnchor, source);
    if (e) entries.push(e);
  }
  return entries;
}

function slugify(s: string): string {
  return s
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

export interface CatalogFilter {
  kind?: CatalogKind;
  categoryAnchor?: string;
  source?: string;
  query?: string;
}

export function filterCatalog(entries: CatalogEntry[], filter: CatalogFilter): CatalogEntry[] {
  const q = filter.query?.toLowerCase();
  return entries.filter((e) => {
    if (filter.kind && !e.kinds.includes(filter.kind)) return false;
    if (filter.categoryAnchor && e.categoryAnchor !== filter.categoryAnchor) return false;
    if (filter.source && e.source !== filter.source) return false;
    if (q && !(`${e.name} ${e.description}`.toLowerCase().includes(q))) return false;
    return true;
  });
}

/**
 * Scan an Awesome-LLM-Apps checkout for real app directories (each app has a
 * README; apps live in HTML tables + local dirs, not a markdown link list).
 */
export function scanLlmAppsDir(
  root: string,
  source = "Shubhamsaboo/awesome-llm-apps",
  readDir: (p: string) => string[] = defaultReadDir,
  isDir: (p: string) => boolean = defaultIsDir,
  exists: (p: string) => boolean = defaultExists,
): CatalogEntry[] {
  const entries: CatalogEntry[] = [];
  const SKIP = new Set(["node_modules", ".git", "build", "dist", "__pycache__", ".venv", "venv", "docs", ".github"]);
  const join = (a: string, b: string) => (a.endsWith("/") ? a + b : a + "/" + b);

  const walk = (dir: string, rel: string, depth: number): void => {
    if (depth > 4) return;
    let children: string[] = [];
    try {
      children = readDir(dir);
    } catch {
      return;
    }
    const hasReadme = children.some((c) => /^readme(\.md|\.txt)?$/i.test(c) || c === "README.md");
    if (rel !== "" && hasReadme) {
      const name = rel.split("/").pop() ?? rel;
      const group = rel.includes("/") ? rel.split("/")[0]! : "root";
      const hay = `${name} ${group}`;
      const kinds = classifyKinds(hay, "", slugify(group), group);
      entries.push({
        name: rel,
        url: rel,
        description: `Local app in ${source} under ${group}`,
        category: group,
        categoryAnchor: slugify(group),
        source,
        language: ["unknown"],
        transport: ["local"],
        platforms: [],
        kinds,
        verified: false,
        enabled: false,
      });
    }
    for (const c of children) {
      if (SKIP.has(c) || c.startsWith(".")) continue;
      const p = join(dir, c);
      if (isDir(p)) walk(p, rel ? `${rel}/${c}` : c, depth + 1);
    }
  };

  if (!exists(root)) return [];
  walk(root, "", 0);
  return entries;
}

// lazily import node fs to keep pure-parse usage dependency-light
import { readdirSync, statSync, existsSync } from "node:fs";
function defaultReadDir(p: string): string[] {
  return readdirSync(p);
}
function defaultIsDir(p: string): boolean {
  try {
    return statSync(p).isDirectory();
  } catch {
    return false;
  }
}
function defaultExists(p: string): boolean {
  return existsSync(p);
}
