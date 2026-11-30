/**
 * Environment-based API key configuration.
 *
 * Security posture (see mcp-server-security + android-pt):
 *  - Fail-closed: a referenced secret that is unset/empty throws, never silently "".
 *  - Per-server scoped env: downstream servers get ONLY keys explicitly mapped
 *    for them plus a minimal safe base; the full process env is NOT inherited.
 *  - Redaction: known secret values are stripped from anything we log/audit.
 *  - Secrets are read from the environment at runtime; only NAMES live in config.
 */
import { readFileSync } from "node:fs";

export class SecretError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SecretError";
  }
}

/** Keys whose VALUES should be treated as secrets and redacted. */
export const SECRET_NAME_RE = /(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|PRIVATE|PEPPER|APIKEY|API_KEY|AUTH|SESSION)/i;

/** Names never passed down to a child process implicitly. */
export const SAFE_BASE_ENV_KEYS = [
  "PATH",
  "HOME",
  "LANG",
  "LC_ALL",
  "LC_CTYPE",
  "TZ",
  "TMPDIR",
  "TEMP",
  "TMP",
  "SYSTEMROOT",
  "COMSPEC",
  "PATHEXT",
  "USERPROFILE",
  "APPDATA",
  "LOCALAPPDATA",
  "NODE_ENV",
] as const;

/** Minimal length before we bother redacting (avoids clobbering short strings). */
const MIN_REDACT_LEN = 3;

/** Parse `.env` file content. Does NOT expand variables; does NOT override. */
export function parseDotEnv(src: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const rawLine of src.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line === "" || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim();
    if (key === "") continue;
    let value = line.slice(eq + 1).trim();
    if (
      (value.startsWith('"') && value.endsWith('"') && value.length >= 2) ||
      (value.startsWith("'") && value.endsWith("'") && value.length >= 2)
    ) {
      value = value.slice(1, -1);
    }
    out[key] = value;
  }
  return out;
}

export interface LoadDotEnvResult {
  loaded: number;
  keys: string[];
}

/**
 * Load a `.env` file into `env`. Existing keys are NOT overridden (process env
 * wins). Missing file is not an error. Returns count actually applied.
 */
export function loadDotEnv(path: string, env: NodeJS.ProcessEnv = process.env): LoadDotEnvResult {
  let src: string;
  try {
    src = readFileSync(path, "utf8");
  } catch {
    return { loaded: 0, keys: [] };
  }
  const parsed = parseDotEnv(src);
  const keys: string[] = [];
  for (const [k, v] of Object.entries(parsed)) {
    if (env[k] === undefined) {
      env[k] = v;
      keys.push(k);
    }
  }
  return { loaded: keys.length, keys };
}

const VAR_NAME_RE = /[A-Za-z_][A-Za-z0-9_]*/;

/**
 * Interpolate `${VAR}` and `$VAR` from `env`. `$$` escapes to a literal `$`.
 * Fail-closed by default: unknown OR empty vars throw SecretError. With
 * `required:false`, unknown vars become "".
 */
export function interpolateEnv(
  value: string,
  env: NodeJS.ProcessEnv | Record<string, string | undefined>,
  opts: { required?: boolean } = {},
): string {
  const required = opts.required ?? true;
  let out = "";
  let i = 0;
  while (i < value.length) {
    const ch = value[i]!;
    if (ch === "$") {
      const next = value[i + 1];
      if (next === "$") {
        out += "$";
        i += 2;
        continue;
      }
      if (next === "{") {
        const end = value.indexOf("}", i + 2);
        if (end === -1) {
          out += ch;
          i += 1;
          continue;
        }
        const name = value.slice(i + 2, end);
        out += resolveVar(name, env, required);
        i = end + 1;
        continue;
      }
      const rest = value.slice(i + 1);
      const m = VAR_NAME_RE.exec(rest);
      if (m && m.index === 0) {
        out += resolveVar(m[0], env, required);
        i += 1 + m[0].length;
        continue;
      }
      out += ch;
      i += 1;
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

function resolveVar(
  name: string,
  env: NodeJS.ProcessEnv | Record<string, string | undefined>,
  required: boolean,
): string {
  const v = env[name];
  if (v === undefined || v === "") {
    if (required) throw new SecretError(`Required secret "${name}" is not set (fail-closed).`);
    return "";
  }
  return v;
}

/** Replace every occurrence of any known secret value with [REDACTED]. */
export function redactSecrets(text: string, secrets: Iterable<string>): string {
  const vals = [...secrets].filter((s) => typeof s === "string" && s.length >= MIN_REDACT_LEN);
  vals.sort((a, b) => b.length - a.length); // longest first
  let out = text;
  for (const s of vals) {
    out = out.split(s).join("[REDACTED]");
  }
  return out;
}

/** Collect values of env keys whose names look like secrets. */
export function collectSecretValues(env: NodeJS.ProcessEnv | Record<string, string | undefined>): string[] {
  const vals: string[] = [];
  for (const [k, v] of Object.entries(env)) {
    if (typeof v === "string" && v.length >= MIN_REDACT_LEN && SECRET_NAME_RE.test(k)) {
      vals.push(v);
    }
  }
  return vals;
}

/** Recursively drop secret-ish keys from a JSON-able value (defense in depth). */
export function stripSecretKeys<T>(value: T): T {
  if (Array.isArray(value)) return value.map((v) => stripSecretKeys(v)) as unknown as T;
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (k === "env" || k === "secrets" || k === "credentials" || SECRET_NAME_RE.test(k)) continue;
      out[k] = stripSecretKeys(v);
    }
    return out as unknown as T;
  }
  return value;
}
