import { spawn } from "node:child_process";
import { Context, Effect, Layer } from "effect";
import { BrokerConfig, type BrokerConfigData } from "./config.js";
import { CommandError, SecurityViolationError, ValidationError } from "./errors.js";
import { redactDeep, redactSecrets } from "./redaction.js";
import { ALLOWLISTED_RECIPE_HOSTS, type VerifyRecipeInput } from "./schema.js";

export interface VerifyRecipeSamplePoint {
  readonly index: number;
  readonly observed: number;
  readonly predicted: number;
  readonly abs_err: number;
}

export interface VerifyRecipeResult {
  readonly matched_cells: number;
  readonly total_cells: number;
  readonly exact_match_ratio: number;
  readonly max_abs_err: number;
  readonly rms_err: number;
  readonly pearson_r: number;
  readonly verdict: "EXACT_MATCH" | "STRONG_MATCH" | "PARTIAL_MATCH" | "NO_MATCH";
  readonly atol_used: number;
  readonly sample_comparison: ReadonlyArray<VerifyRecipeSamplePoint>;
}

export interface RecipeVerifierService {
  readonly verifyRecipe: (
    input: VerifyRecipeInput,
    internalTestOptions?: { readonly localFixturePath?: string },
  ) => Effect.Effect<
    VerifyRecipeResult,
    SecurityViolationError | ValidationError | CommandError
  >;
}

export class RecipeVerifier extends Context.Tag("colab-research-broker/RecipeVerifier")<
  RecipeVerifier,
  RecipeVerifierService
>() {}

const ALLOWLIST_SET = new Set<string>(ALLOWLISTED_RECIPE_HOSTS);

const BANNED_EXPR_PATTERNS: ReadonlyArray<{ readonly re: RegExp; readonly reason: string }> = [
  { re: /__/, reason: "dunder identifiers are forbidden" },
  { re: /[\n\r;\\`]/, reason: "multi-statement or escape characters are forbidden" },
  { re: /:=/, reason: "assignment expressions are forbidden" },
  {
    re: /\b(import|open|exec|eval|compile|getattr|setattr|delattr|globals|locals|vars|builtins|breakpoint|input|os|sys|subprocess|shutil|pathlib|socket|urllib|http|lambda|class|def|yield|await|async|with|try|raise|del|type|object|for|in)\b/,
    reason: "forbidden Python keyword or module reference",
  },
  {
    re: /(?<!\bnp)\.[A-Za-z_]/,
    reason: "attribute access is only permitted on 'np.<function>'",
  },
];

export function validateAllowlistedRecipeUrl(
  rawUrl: string,
): Effect.Effect<URL, SecurityViolationError | ValidationError> {
  return Effect.try({
    try: () => {
      let parsed: URL;
      try {
        parsed = new URL(rawUrl.trim());
      } catch {
        throw new ValidationError({ message: "source_url_allowlisted is not a valid URL." });
      }
      if (parsed.protocol !== "https:") {
        throw new SecurityViolationError({
          message: `Only https:// URLs are permitted (got '${parsed.protocol}').`,
        });
      }
      if (parsed.username || parsed.password) {
        throw new SecurityViolationError({
          message: "URLs with embedded credentials are forbidden.",
        });
      }
      if (parsed.port && parsed.port !== "443") {
        throw new SecurityViolationError({
          message: `Non-standard port '${parsed.port}' is forbidden.`,
        });
      }
      const host = parsed.hostname.toLowerCase().replace(/\.$/, "");
      if (!ALLOWLIST_SET.has(host)) {
        throw new SecurityViolationError({
          message: `Disallowed host '${host}'. Permitted hosts: ${ALLOWLISTED_RECIPE_HOSTS.join(", ")}`,
        });
      }
      return parsed;
    },
    catch: (err) =>
      err instanceof SecurityViolationError || err instanceof ValidationError
        ? err
        : new SecurityViolationError({ message: "URL validation failed." }),
  });
}

export function validateTransformExpression(
  expr: string,
): Effect.Effect<string, SecurityViolationError | ValidationError> {
  return Effect.try({
    try: () => {
      const trimmed = expr.trim();
      if (!trimmed || trimmed.length > 300) {
        throw new ValidationError({
          message: "transform_expr must be between 1 and 300 characters.",
        });
      }
      for (const { re, reason } of BANNED_EXPR_PATTERNS) {
        if (re.test(trimmed)) {
          throw new SecurityViolationError({
            message: `Unsafe transform_expr rejected: ${reason}.`,
          });
        }
      }
      return trimmed;
    },
    catch: (err) =>
      err instanceof SecurityViolationError || err instanceof ValidationError
        ? err
        : new SecurityViolationError({ message: "Expression validation failed." }),
  });
}

interface PythonVerifierOutput {
  readonly ok: boolean;
  readonly result?: VerifyRecipeResult;
  readonly error_type?: "security" | "verification";
  readonly message?: string;
}

function runIsolatedVerifierProcess(
  config: BrokerConfigData,
  payload: Record<string, unknown>,
  allowTestFixture: boolean,
): Effect.Effect<VerifyRecipeResult, SecurityViolationError | ValidationError | CommandError> {
  return Effect.async<
    VerifyRecipeResult,
    SecurityViolationError | ValidationError | CommandError
  >((resume) => {
    const childEnv: NodeJS.ProcessEnv = {
      PATH: process.env.PATH ?? "/usr/local/bin:/usr/bin:/bin",
      TMPDIR: process.env.TMPDIR ?? config.tmpLogDir,
      PYTHONDONTWRITEBYTECODE: "1",
      PYTHONNOUSERSITE: "0",
      CI: "1",
      NO_COLOR: "1",
    };
    if (allowTestFixture) {
      childEnv.BROKER_ALLOW_TEST_FIXTURE = "1";
    }

    const child = spawn(config.pythonBin, ["-I", "-u", config.verifyScriptPath], {
      cwd: config.tmpLogDir,
      stdio: ["pipe", "pipe", "pipe"],
      env: childEnv,
    });

    let stdout = "";
    let stderr = "";
    let settled = false;

    const finish = (
      eff: Effect.Effect<
        VerifyRecipeResult,
        SecurityViolationError | ValidationError | CommandError
      >,
    ) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resume(eff);
    };

    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      finish(
        Effect.fail(
          new CommandError({
            message: `Recipe verifier timed out after ${config.verifyTimeoutMs}ms.`,
          }),
        ),
      );
    }, config.verifyTimeoutMs);

    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");

    child.stdout.on("data", (chunk: string) => {
      if (stdout.length < 256_000) stdout += chunk;
    });
    child.stderr.on("data", (chunk: string) => {
      if (stderr.length < 64_000) stderr += chunk;
    });

    child.on("error", (err) => {
      finish(
        Effect.fail(
          new CommandError({
            message: `Failed to launch recipe verifier: ${redactSecrets(err.message, [
              config.authToken,
            ])}`,
          }),
        ),
      );
    });

    child.on("close", (code) => {
      const trimmedOut = stdout.trim();
      const lastLine = trimmedOut.split(/\r?\n/).pop() ?? "";
      try {
        const parsed = JSON.parse(lastLine) as PythonVerifierOutput;
        if (parsed.ok && parsed.result) {
          finish(Effect.succeed(redactDeep(parsed.result, [config.authToken])));
          return;
        }
        const msg = redactSecrets(parsed.message ?? "Verification failed.", [config.authToken]);
        if (parsed.error_type === "security") {
          finish(Effect.fail(new SecurityViolationError({ message: msg })));
          return;
        }
        finish(Effect.fail(new ValidationError({ message: msg })));
      } catch {
        const errDetail = redactSecrets(stderr || stdout || `exit code ${code}`, [
          config.authToken,
        ]).slice(0, 300);
        finish(
          Effect.fail(
            new CommandError({
              message: `Recipe verifier returned invalid output (code=${code}): ${errDetail}`,
              exitCode: code ?? undefined,
            }),
          ),
        );
      }
    });

    child.stdin.write(JSON.stringify(payload));
    child.stdin.end();

    return Effect.sync(() => {
      clearTimeout(timer);
      if (!child.killed) {
        child.kill("SIGKILL");
      }
    });
  });
}

export function makeRecipeVerifier(config: BrokerConfigData): RecipeVerifierService {
  return {
    verifyRecipe: (input, internalTestOptions) =>
      Effect.gen(function* () {
        const parsedUrl = yield* validateAllowlistedRecipeUrl(input.source_url_allowlisted);
        const safeExpr = yield* validateTransformExpression(input.transform_expr);
        const allowFixture = Boolean(internalTestOptions?.localFixturePath);

        const payload: Record<string, unknown> = {
          prng_forensics_dir: config.prngForensicsDir,
          source_url_allowlisted: parsedUrl.toString(),
          sheet: input.sheet ?? "",
          col_or_row_spec: input.col_or_row_spec,
          prng_engine: input.prng_engine,
          seed: input.seed,
          offset: input.offset,
          transform_expr: safeExpr,
          atol: input.atol ?? 1e-6,
        };
        if (allowFixture && internalTestOptions?.localFixturePath) {
          payload.local_fixture_path = internalTestOptions.localFixturePath;
        }

        return yield* runIsolatedVerifierProcess(config, payload, allowFixture);
      }),
  };
}

export const RecipeVerifierLive = Layer.effect(
  RecipeVerifier,
  Effect.map(BrokerConfig, (cfg) => makeRecipeVerifier(cfg)),
);
