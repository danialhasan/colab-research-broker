import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { verifyBearerTokenConstantTime } from "../src/auth.js";
import { parseColabSessions, parseColabUsage } from "../src/colab.js";
import { redactDeep, redactSecrets } from "../src/redaction.js";

describe("Security primitives, Colab parsers, and setup-token.sh hygiene", () => {
  it("performs constant-time bearer verification accurately", () => {
    const expected = "a".repeat(64);
    expect(verifyBearerTokenConstantTime(expected, expected)).toBe(true);
    expect(verifyBearerTokenConstantTime("a".repeat(63) + "b", expected)).toBe(false);
    expect(verifyBearerTokenConstantTime("short", expected)).toBe(false);
    expect(verifyBearerTokenConstantTime("", expected)).toBe(false);
  });

  it("parses real Colab CLI usage & sessions output while stripping update notices", () => {
    const sampleUsage = [
      "[colab] A new version of Colab CLI is available: 0.8.1 (current: 0.8.0)",
      "[colab] Run 'colab update' to update.",
      '[colab] To silence this check, set "enable_update_check": false in ~/.config/colab-cli/settings.json',
      "",
      "Current balance: 2389.90 compute units",
      "Usage rate: 2.73/hr",
      "Active assignments: 1",
    ].join("\n");

    expect(parseColabUsage(sampleUsage)).toEqual({
      live_balance_cu: 2389.9,
      usage_rate_cu_per_hr: 2.73,
      active_assignments: 1,
    });

    const cleanSessions = [
      "[colab] A new version of Colab CLI is available: 0.8.1 (current: 0.8.0)",
      "[colab] No active sessions found on server.",
    ].join("\n");
    expect(parseColabSessions(cleanSessions)).toEqual({ active_sessions: [] });

    const activeSessions = [
      "[colab] A new version of Colab CLI is available: 0.8.1 (current: 0.8.0)",
      "[?] gpu-l4-s-abc123 | Hardware: L4 | https://m-s-xyz.prod.colab.googleusercontent.com/?colab-runtime-proxy-token=TOPSECRET",
    ].join("\n");
    const parsedActive = parseColabSessions(activeSessions);
    expect(parsedActive.active_sessions.length).toBe(1);
    expect(parsedActive.active_sessions[0]).not.toContain("TOPSECRET");
    expect(parsedActive.active_sessions[0]).not.toContain("m-s-xyz.prod.colab.googleusercontent.com");
  });

  it("recursively redacts OAuth tokens, proxy tokens, Bearer headers, and broker secrets", () => {
    const brokerSecret = "deadbeefdeadbeefdeadbeefdeadbeef";
    const sample = {
      msg: `Authorization: Bearer ${brokerSecret} ya29.a0AfB_byC1234567890abcdef 1//04abcdef1234567890xyz`,
      nested: ["https://abc123.prod.colab.googleusercontent.com/api?access_token=secret123"],
    };
    const cleaned = redactDeep(sample, [brokerSecret]);
    expect(cleaned.msg).not.toContain(brokerSecret);
    expect(cleaned.msg).not.toContain("ya29.a0AfB");
    expect(cleaned.msg).not.toContain("1//04abcdef");
    expect(cleaned.nested[0]).not.toContain("secret123");
    expect(cleaned.nested[0]).not.toContain("abc123.prod.colab.googleusercontent.com");
    expect(redactSecrets("colab-runtime-proxy-token=abc123")).toBe(
      "colab-runtime-proxy-token=REDACTED",
    );
  });

  it("setup-token.sh creates chmod 600 token without printing it unless --show is passed", () => {
    const dir = mkdtempSync(join(tmpdir(), "broker-token-script-"));
    const tokenPath = join(dir, "token");
    try {
      const script = join(process.cwd(), "scripts", "setup-token.sh");
      const outHidden = execFileSync("bash", [script], {
        env: { PATH: process.env.PATH ?? "", HOME: dir, BROKER_TOKEN_PATH: tokenPath },
        encoding: "utf8",
      });
      const tokenVal = readFileSync(tokenPath, "utf8").trim();
      expect(tokenVal).toMatch(/^[0-9a-f]{64}$/);
      expect(statSync(tokenPath).mode & 0o777).toBe(0o600);
      expect(outHidden).not.toContain(tokenVal);

      const outShown = execFileSync("bash", [script, "--show"], {
        env: { PATH: process.env.PATH ?? "", HOME: dir, BROKER_TOKEN_PATH: tokenPath },
        encoding: "utf8",
      });
      expect(outShown).toContain(tokenVal);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
