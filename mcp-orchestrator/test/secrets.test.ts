import { describe, it, expect } from "vitest";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  parseDotEnv,
  loadDotEnv,
  interpolateEnv,
  redactSecrets,
  collectSecretValues,
  SecretError,
} from "../src/security/secrets.js";

describe("parseDotEnv", () => {
  it("parses KEY=VALUE, ignores comments/blank lines, trims, strips quotes", () => {
    const src = [
      "# comment",
      "",
      "A=1",
      "  B = two  ",
      'C="three"',
      "D='four'",
      "EMPTY=",
      "NOQUOTE=a=b=c",
      "not a line",
    ].join("\n");
    expect(parseDotEnv(src)).toEqual({
      A: "1",
      B: "two",
      C: "three",
      D: "four",
      EMPTY: "",
      NOQUOTE: "a=b=c",
    });
  });

  it("does not expand variables itself", () => {
    expect(parseDotEnv("X=$HOME\nY=${HOME}")).toEqual({ X: "$HOME", Y: "${HOME}" });
  });
});

describe("loadDotEnv", () => {
  it("loads from file into env without overriding pre-existing keys", () => {
    const dir = mkdtempSync(join(tmpdir(), "env-"));
    const f = join(dir, ".env");
    writeFileSync(f, "KEEP=fromfile\nNEW=added\n");
    const env: NodeJS.ProcessEnv = { KEEP: "existing" };
    const res = loadDotEnv(f, env);
    expect(env.KEEP).toBe("existing");
    expect(env.NEW).toBe("added");
    expect(res.loaded).toBe(1);
  });

  it("returns loaded=0 for missing file (does not throw)", () => {
    expect(loadDotEnv("/nonexistent/.env", {}).loaded).toBe(0);
  });
});

describe("interpolateEnv", () => {
  const env = { FOO: "foo", BAR: "bar", EMPTY: "" };

  it("replaces ${VAR} and $VAR", () => {
    expect(interpolateEnv("${FOO}-x-$BAR", env)).toBe("foo-x-bar");
  });

  it("throws SecretError on missing required var (fail-closed)", () => {
    expect(() => interpolateEnv("${MISSING}", env)).toThrow(SecretError);
    expect(() => interpolateEnv("$MISSING", env)).toThrow(/MISSING/);
  });

  it("treats empty string as missing when required", () => {
    expect(() => interpolateEnv("${EMPTY}", env)).toThrow(SecretError);
  });

  it("leaves unknown vars empty when optional", () => {
    expect(interpolateEnv("a${MISSING}b", env, { required: false })).toBe("ab");
  });

  it("escapes $$ to a literal $", () => {
    expect(interpolateEnv("$$FOO", env)).toBe("$FOO");
  });
});

describe("redactSecrets", () => {
  it("replaces known secret values, longest first", () => {
    const secrets = ["abc", "abcdef", "sekret-token"];
    expect(redactSecrets("token=abcdef key=abc pw=sekret-token", secrets)).toBe(
      "token=[REDACTED] key=[REDACTED] pw=[REDACTED]",
    );
  });

  it("ignores empty/very short secrets to avoid clobbering output", () => {
    expect(redactSecrets("a b c", ["", "a", "b"])).toBe("a b c");
  });
});

describe("collectSecretValues", () => {
  it("collects values of keys matching secret name patterns", () => {
    const env = {
      GITHUB_TOKEN: "ghp_xxxxxxxxxxxx",
      OPENAI_API_KEY: "sk-abc",
      ANTHROPIC_API_KEY: "sk-ant",
      PATH: "/usr/bin",
      HOME: "/home/u",
      MCP_ORCHESTRATOR_TRANSPORT: "stdio",
    };
    const vals = collectSecretValues(env);
    expect(vals).toContain("ghp_xxxxxxxxxxxx");
    expect(vals).toContain("sk-abc");
    expect(vals).toContain("sk-ant");
    expect(vals).not.toContain("/usr/bin");
    expect(vals).not.toContain("stdio");
  });
});
