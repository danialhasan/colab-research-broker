import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { delimiter, dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { Context, Effect, Layer } from "effect";
import { AuthError } from "./errors.js";
import { DEFAULT_GLOBAL_REMAINING_CAP_CU, PER_JOB_MAX_CU } from "./schema.js";

export interface BrokerConfigData {
  readonly host: string;
  readonly port: number;
  readonly prngForensicsDir: string;
  readonly colabBin: string;
  readonly pythonBin: string;
  readonly statePath: string;
  readonly oauthStateDir?: string;
  readonly tokenPath: string;
  readonly authToken: string;
  readonly globalCuCap: number;
  readonly perJobMaxCu: number;
  readonly tmpLogDir: string;
  readonly verifyScriptPath: string;
  readonly verifyTimeoutMs: number;
}

export class BrokerConfig extends Context.Tag("colab-research-broker/BrokerConfig")<
  BrokerConfig,
  BrokerConfigData
>() {}

function resolveProjectRoot(): string {
  const thisDir = dirname(fileURLToPath(import.meta.url));
  return resolve(thisDir, "..");
}

export function detectPythonBinary(explicit = process.env.PYTHON_BIN, path = process.env.PATH ?? ""): string {
  if (explicit?.trim()) return explicit.trim();

  // Keep virtual environment paths intact and use the verifier's isolated import mode.
  const candidates = new Set(path.split(delimiter).filter(isAbsolute));
  const check = [
    "from importlib.util import find_spec",
    "if not (find_spec('numpy') and find_spec('openpyxl')): raise SystemExit(1)",
  ].join("\n");
  for (const dir of candidates) {
    const candidate = join(dir, "python3");
    if (!existsSync(candidate)) continue;
    const probe = spawnSync(candidate, ["-I", "-c", check], {
      env: { PATH: path },
      stdio: "ignore",
      timeout: 2000,
    });
    if (probe.status === 0) return candidate;
  }
  return "python3";
}

export function loadAuthToken(tokenPath: string, envToken?: string): Effect.Effect<string, AuthError> {
  return Effect.try({
    try: () => {
      if (envToken && envToken.trim().length > 0) {
        const trimmed = envToken.trim();
        if (trimmed.length < 16) {
          throw new AuthError({
            message: "BROKER_AUTH_TOKEN must be at least 16 characters long.",
          });
        }
        return trimmed;
      }
      if (!existsSync(tokenPath)) {
        throw new AuthError({
          message:
            "Broker auth token not found. Set BROKER_AUTH_TOKEN or run scripts/setup-token.sh.",
        });
      }
      const raw = readFileSync(tokenPath, "utf8").trim();
      if (raw.length < 16) {
        throw new AuthError({
          message: "Stored broker auth token must be at least 16 characters long.",
        });
      }
      return raw;
    },
    catch: (err) =>
      err instanceof AuthError
        ? err
        : new AuthError({ message: "Failed to load broker authentication token." }),
  });
}

function parsePositiveNumber(raw: string | undefined, fallback: number): number {
  if (!raw) return fallback;
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    return fallback;
  }
  return parsed;
}

function parsePort(raw: string | undefined, fallback: number): number {
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isInteger(parsed) || parsed < 0 || parsed > 65535) {
    return fallback;
  }
  return parsed;
}

export function loadConfigFromEnv(
  env: NodeJS.ProcessEnv = process.env,
): Effect.Effect<BrokerConfigData, AuthError> {
  return Effect.gen(function* () {
    const home = homedir();
    const configDir = join(home, ".config", "colab-research-broker");
    const tokenPath = env.BROKER_TOKEN_PATH?.trim() || join(configDir, "token");
    const authToken = yield* loadAuthToken(tokenPath, env.BROKER_AUTH_TOKEN);
    const projectRoot = resolveProjectRoot();

    return {
      host: env.HOST?.trim() || "127.0.0.1",
      port: parsePort(env.PORT, 4789),
      prngForensicsDir:
        env.PRNG_FORENSICS_DIR?.trim() || join(home, "OpenResearch", "prng-forensics"),
      colabBin: env.COLAB_BIN?.trim() || join(home, ".local", "bin", "colab"),
      pythonBin: detectPythonBinary(env.PYTHON_BIN ?? "", env.PATH),
      statePath: env.BROKER_STATE_PATH?.trim() || join(configDir, "state.json"),
      tokenPath,
      authToken,
      globalCuCap: parsePositiveNumber(env.GLOBAL_CU_CAP, DEFAULT_GLOBAL_REMAINING_CAP_CU),
      perJobMaxCu: PER_JOB_MAX_CU,
      tmpLogDir: env.BROKER_LOG_DIR?.trim() || tmpdir(),
      verifyScriptPath: join(projectRoot, "python", "verify_recipe.py"),
      verifyTimeoutMs: parsePositiveNumber(env.VERIFY_TIMEOUT_MS, 25_000),
    };
  });
}

export const BrokerConfigLive = Layer.effect(BrokerConfig, loadConfigFromEnv());
