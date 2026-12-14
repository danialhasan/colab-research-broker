import { execFile } from "node:child_process";
import { randomBytes } from "node:crypto";
import { unlinkSync } from "node:fs";
import { join } from "node:path";
import { promisify } from "node:util";
import { Context, Effect, Layer } from "effect";
import { BrokerConfig, type BrokerConfigData } from "./config.js";
import { CommandError } from "./errors.js";
import { redactSecrets } from "./redaction.js";

const execFileAsync = promisify(execFile);

export interface ColabUsageResult {
  readonly live_balance_cu: number | null;
  readonly usage_rate_cu_per_hr: number | null;
  readonly active_assignments: number | null;
}

export interface ColabSessionsResult {
  readonly active_sessions: ReadonlyArray<string>;
}

export interface ColabCliService {
  readonly getUsage: () => Effect.Effect<ColabUsageResult, CommandError>;
  readonly getSessions: () => Effect.Effect<ColabSessionsResult, CommandError>;
}

export class ColabCli extends Context.Tag("colab-research-broker/ColabCli")<
  ColabCli,
  ColabCliService
>() {}

function stripNoticeLines(raw: string): ReadonlyArray<string> {
  return raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => {
      if (!line) return false;
      if (line.startsWith("[colab] A new version of Colab CLI")) return false;
      if (line.startsWith("[colab] Run 'colab update'")) return false;
      if (line.startsWith("[colab] To silence this check")) return false;
      return true;
    });
}

export function parseColabUsage(raw: string): ColabUsageResult {
  const balanceMatch = raw.match(/Current balance:\s*([0-9]+(?:\.[0-9]+)?)\s*compute units/i);
  const rateMatch = raw.match(/Usage rate:\s*([0-9]+(?:\.[0-9]+)?)\s*\/\s*hr/i);
  const assignMatch = raw.match(/Active assignments:\s*(\d+)/i);
  return {
    live_balance_cu: balanceMatch?.[1] ? Number.parseFloat(balanceMatch[1]) : null,
    usage_rate_cu_per_hr: rateMatch?.[1] ? Number.parseFloat(rateMatch[1]) : null,
    active_assignments: assignMatch?.[1] ? Number.parseInt(assignMatch[1], 10) : null,
  };
}

export function parseColabSessions(
  raw: string,
  extraSecrets: ReadonlyArray<string> = [],
): ColabSessionsResult {
  if (/No active sessions found on server\./i.test(raw)) {
    return { active_sessions: [] };
  }
  const lines = stripNoticeLines(raw).filter(
    (line) => !/^\[colab\]\s+No active sessions/i.test(line),
  );
  return {
    active_sessions: lines.map((line) => redactSecrets(line, extraSecrets).slice(0, 200)),
  };
}

function runColabSubcommand(
  config: BrokerConfigData,
  subcommand: "usage" | "sessions",
): Effect.Effect<string, CommandError> {
  return Effect.tryPromise({
    try: async () => {
      const cfgPath = join(
        config.tmpLogDir,
        `colab-broker-ro-${process.pid}-${randomBytes(4).toString("hex")}.json`,
      );
      try {
        // Strict execFile (no shell) and --config placed strictly BEFORE subcommand.
        const env: NodeJS.ProcessEnv = {
          PATH: process.env.PATH ?? "/usr/local/bin:/usr/bin:/bin",
          HOME: process.env.HOME ?? "",
          USER: process.env.USER ?? "",
          TMPDIR: process.env.TMPDIR ?? config.tmpLogDir,
          CI: "1",
          NO_COLOR: "1",
          COLAB_CLI_ASSIGN_RETRIES: "0",
        };
        const { stdout, stderr } = await execFileAsync(
          config.colabBin,
          ["--config", cfgPath, subcommand],
          {
            timeout: 20_000,
            maxBuffer: 256 * 1024,
            env,
          },
        );
        return `${stdout ?? ""}\n${stderr ?? ""}`;
      } finally {
        try {
          unlinkSync(cfgPath);
        } catch {
          // Ephemeral config file may not have been written for read-only commands.
        }
      }
    },
    catch: (cause) => {
      const err = cause as { code?: number; message?: string; stderr?: string };
      const detail = redactSecrets(
        String(err?.stderr || err?.message || cause),
        [config.authToken],
      ).slice(0, 300);
      return new CommandError({
        message: `colab ${subcommand} failed: ${detail}`,
        exitCode: typeof err?.code === "number" ? err.code : undefined,
      });
    },
  });
}

export function makeColabCli(config: BrokerConfigData): ColabCliService {
  return {
    getUsage: () => Effect.map(runColabSubcommand(config, "usage"), parseColabUsage),
    getSessions: () =>
      Effect.map(runColabSubcommand(config, "sessions"), (raw) =>
        parseColabSessions(raw, [config.authToken]),
      ),
  };
}

export const ColabCliLive = Layer.effect(
  ColabCli,
  Effect.map(BrokerConfig, (cfg) => makeColabCli(cfg)),
);
