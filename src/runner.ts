import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import {
  closeSync,
  constants,
  existsSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { lstat, open, realpath } from "node:fs/promises";
import { dirname, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { Context, Effect, Layer } from "effect";
import { BrokerConfig, type BrokerConfigData } from "./config.js";
import {
  type BudgetExceededError,
  CommandError,
  type ConcurrencyLimitError,
  type NotFoundError,
  type StorageError,
  ValidationError,
} from "./errors.js";
import { BrokerLedger, type BrokerLedgerService } from "./ledger.js";
import { redactDeep, redactSecrets } from "./redaction.js";
import { MANIFEST_ID, MAX_STREAM_LENGTH, MIN_STREAM_LENGTH } from "./schema.js";
import type {
  AdmissionInfo,
  ScanMode,
  BrokerJobRecord,
  JobStatusInput,
  SubmitScanInput,
} from "./schema.js";

export interface SubmitScanResult extends SubmitScanInput, Partial<AdmissionInfo> {
  readonly job_id: string;
  readonly status: "running" | "dry_run";
  readonly log_summary_path: string;
  readonly mode: ScanMode;
  readonly deep_offset: boolean;
  readonly stream_length: number;
  readonly dry_run: boolean;
  readonly entrypoint: string;
  readonly scanner: string;
}

export interface CompactJobStatus {
  readonly mode: ScanMode;
  readonly job_id: string;
  readonly stage_name: string;
  readonly status: "running" | "completed" | "failed" | "dry_run";
  readonly elapsed_s: number;
  readonly cu_spent_est: number;
  readonly stage_progress: string;
  readonly hits_found: number;
  readonly last_milestone: string;
  readonly error_if_any: string | null;
}

export interface ProcessSpawner {
  readonly spawnDetached: (params: {
    readonly command: string;
    readonly args: ReadonlyArray<string>;
    readonly cwd: string;
    readonly logPath: string;
    readonly env: NodeJS.ProcessEnv;
    readonly manifestFd?: number;
  }) => Effect.Effect<number, CommandError>;
}

export interface ScanRunnerService {
  readonly submitScan: (
    input: SubmitScanInput,
  ) => Effect.Effect<
    SubmitScanResult,
    ValidationError | BudgetExceededError | ConcurrencyLimitError | CommandError | StorageError
  >;
  readonly getJobStatus: (
    input: JobStatusInput,
  ) => Effect.Effect<CompactJobStatus, NotFoundError | StorageError>;
}

export class ScanRunner extends Context.Tag("colab-research-broker/ScanRunner")<
  ScanRunner,
  ScanRunnerService
>() {}

const MAX_STATUS_JSON_BYTES = 1000;
const LOG_TAIL_READ_BYTES = 4096;

export const defaultProcessSpawner: ProcessSpawner = {
  spawnDetached: ({ command, args, cwd, logPath, env, manifestFd }) =>
    Effect.try({
      try: () => {
        const logFd = openSync(logPath, "a", 0o600);
        try {
          const child = spawn(command, [...args], {
            cwd,
            detached: true,
            stdio: manifestFd === undefined ? ["ignore", logFd, logFd] : ["ignore", logFd, logFd, manifestFd],
            env,
          });
          if (!child.pid) {
            throw new Error("Failed to obtain child process PID.");
          }
          child.unref();
          return child.pid;
        } finally {
          closeSync(logFd);
        }
      },
      catch: (cause) =>
        new CommandError({
          message: `Failed to spawn scan process: ${
            cause instanceof Error ? cause.message : String(cause)
          }`,
        }),
    }),
};

function generateJobId(): string {
  const ts = Date.now().toString(36);
  const rand = randomBytes(4).toString("hex");
  return `job_${ts}_${rand}`;
}

function readLogTail(logPath: string): string {
  if (!existsSync(logPath)) {
    return "";
  }
  try {
    const st = statSync(logPath);
    if (st.size <= 0) return "";
    const bytesToRead = Math.min(st.size, LOG_TAIL_READ_BYTES);
    const offset = Math.max(0, st.size - bytesToRead);
    const buf = Buffer.alloc(bytesToRead);
    const fd = openSync(logPath, "r");
    try {
      const n = readSync(fd, buf, 0, bytesToRead, offset);
      return buf.subarray(0, n).toString("utf8");
    } finally {
      closeSync(fd);
    }
  } catch {
    return "";
  }
}

interface StageCheckpointJson {
  readonly current_phase?: string;
  readonly total_hits?: number;
  readonly sources_completed?: ReadonlyArray<string>;
  readonly sources_requested?: ReadonlyArray<string>;
}

interface StageReceiptJson {
  readonly cu_spent?: number | null;
  readonly error?: string | null;
  readonly remote_exec?: {
    readonly exit_code?: number | null;
    readonly elapsed_s?: number | null;
  } | null;
}

function readStageJsonFile<T>(
  prngForensicsDir: string,
  stageName: string,
  fileName: string,
): T | null {
  if (!/^[a-z0-9_-]{3,40}$/.test(stageName)) {
    return null;
  }
  const resultsRoot = resolve(prngForensicsDir, "results");
  const target = resolve(resultsRoot, stageName, fileName);
  if (!target.startsWith(resultsRoot + sep) || !existsSync(target)) {
    return null;
  }
  try {
    return JSON.parse(readFileSync(target, "utf8")) as T;
  } catch {
    return null;
  }
}

function parseLogTailMetrics(
  tailText: string,
  extraSecrets: ReadonlyArray<string>,
): {
  readonly cuSpentEst: number | null;
  readonly phase: string | null;
  readonly hits: number | null;
  readonly lastMilestone: string;
  readonly errorLine: string | null;
} {
  const lines = tailText
    .split(/\r?\n/)
    .map((l) => redactSecrets(l.trim(), extraSecrets))
    .filter((l) => l.length > 0);

  let cuSpentEst: number | null = null;
  let phase: string | null = null;
  let hits: number | null = null;
  let errorLine: string | null = null;

  for (const line of lines) {
    const cuMatch = line.match(/spent~=\s*([0-9]+(?:\.[0-9]+)?)/i)
      ?? line.match(/cu_spent=\s*([0-9]+(?:\.[0-9]+)?)/i);
    if (cuMatch?.[1]) {
      const val = Number.parseFloat(cuMatch[1]);
      if (Number.isFinite(val)) cuSpentEst = val;
    }

    const phaseMatch = line.match(/\bphase=([^\s]+)/i);
    if (phaseMatch?.[1] && phaseMatch[1] !== "None") {
      phase = phaseMatch[1];
    }

    const hitsMatch = line.match(/\bhits=(\d+)/i);
    if (hitsMatch?.[1]) {
      const val = Number.parseInt(hitsMatch[1], 10);
      if (Number.isFinite(val)) hits = val;
    }

    if (/(?:Error|Exception|DEADLOCK DETECTED|Traceback|failed)/i.test(line)) {
      errorLine = line;
    }
  }

  const lastMilestone = lines.length > 0 ? lines[lines.length - 1]! : "waiting_for_output";
  return { cuSpentEst, phase, hits, lastMilestone, errorLine };
}

function enforceCompactStatusSize(status: CompactJobStatus): CompactJobStatus {
  const truncate = (s: string, max: number): string =>
    s.length <= max ? s : `${s.slice(0, Math.max(0, max - 3))}...`;

  let current: CompactJobStatus = {
    ...status,
    stage_progress: truncate(status.stage_progress, 90),
    last_milestone: truncate(status.last_milestone, 180),
    error_if_any: status.error_if_any ? truncate(status.error_if_any, 200) : null,
  };

  if (Buffer.byteLength(JSON.stringify(current), "utf8") <= MAX_STATUS_JSON_BYTES) {
    return current;
  }

  current = {
    ...current,
    stage_progress: truncate(current.stage_progress, 48),
    last_milestone: truncate(current.last_milestone, 96),
    error_if_any: current.error_if_any ? truncate(current.error_if_any, 96) : null,
  };
  return current;
}

// Keep the verified descriptor open through spawn. The adapter reads fd 3, never
// a caller-supplied path, and rechecks the bytes it packages before allocating CU.
function openManifest(statePath: string, id: string, expectedHash: string) {
  const invalid = () => new ValidationError({
    message: "Expected a registered regular manifest file matching manifest_sha256.",
  });
  return Effect.gen(function* () {
    const { file, root, directory, path } = yield* Effect.acquireRelease(
      Effect.tryPromise({
        try: async () => {
          if (!MANIFEST_ID.test(id)) throw invalid();
          const root = join(await realpath(dirname(statePath)), "manifests");
          const directory = await lstat(root);
          if (!directory.isDirectory()) throw invalid();
          const path = join(root, `${id}.jsonl`);
          const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
          return { file, root, directory, path };
        },
        catch: invalid,
      }),
      ({ file }) => Effect.promise(() => file.close()),
    );
    yield* Effect.tryPromise({
      try: async () => {
        const opened = await file.stat();
        const entry = await lstat(path);
        const parent = await lstat(root);
        if (!opened.isFile() || opened.dev !== entry.dev || opened.ino !== entry.ino ||
            parent.dev !== directory.dev || parent.ino !== directory.ino) throw invalid();
        const hash = createHash("sha256");
        const buffer = Buffer.allocUnsafe(1024 * 1024);
        let position = 0;
        while (true) {
          const { bytesRead } = await file.read(buffer, 0, buffer.length, position);
          if (bytesRead === 0) break;
          hash.update(buffer.subarray(0, bytesRead));
          position += bytesRead;
        }
        if (hash.digest("hex") !== expectedHash) throw invalid();
      },
      catch: invalid,
    });
    return file.fd;
  });
}

export function makeScanRunner(
  config: BrokerConfigData,
  ledger: BrokerLedgerService,
  spawner: ProcessSpawner = defaultProcessSpawner,
): ScanRunnerService {
  const extraSecrets = [config.authToken];

  const submitScan: ScanRunnerService["submitScan"] = (input) =>
    Effect.scoped(Effect.gen(function* () {
      const mode = input.mode ?? "spreadsheet_v1";
      const vector = mode === "pdf_vector_v1";
      const deep = vector || input.deep_offset === true;
      // scanner_gpu.py rounds up for cuFFT. DeepOffsetScanner uses the exact length.
      const streamLength = deep
        ? input.stream_length ?? MAX_STREAM_LENGTH
        : 2 ** Math.ceil(Math.log2(input.stream_length ?? MIN_STREAM_LENGTH));
      const sources = Array.from(new Set(input.sources));
      const dryRun = Boolean(input.dry_run);
      const jobId = generateJobId();
      const logPath = join(config.tmpLogDir, `broker_job_${jobId}.log`);
      // The campaign cleans up colab-prng* configs even with a private bundle directory.
      const cfgPath = join(config.tmpLogDir, `colab-prng-broker-${jobId}.json`);
      const entrypoint = vector ? "vector_campaign.py" : "colab_campaign.py";
      const scanner = deep ? "deep_offset_gpu.py" : "scanner_gpu.py";
      const manifestFd = input.manifest_id && input.manifest_sha256
        ? yield* openManifest(config.statePath, input.manifest_id, input.manifest_sha256)
        : undefined;
      const plan = {
        ...input, mode, sources: input.sources ? sources : undefined,
        dry_run: dryRun, deep_offset: deep, stream_length: streamLength,
        limit_per_source: sources.length ? input.limit_per_source : undefined,
      };
      const args = [
        "-u",
        vector
          ? fileURLToPath(new URL(`../python/${entrypoint}`, import.meta.url))
          : join(config.prngForensicsDir, "src", entrypoint),
        ...(vector ? [] : ["run"]),
        "--stage", input.stage_name,
        "--engines", input.engine_set,
        "--seed-tier", input.seed_tier,
        "--cu-cap", String(input.max_cu),
        "--cfg", cfgPath,
        "--session", `broker-${input.stage_name}`,
      ];
      if (input.manifest_sha256) {
        args.push("--manifest-sha256", input.manifest_sha256);
      } else {
        args.push("--sources", sources.join(","), "--limit-per-source", String(plan.limit_per_source));
      }
      if (input.protocol_sha256) args.push("--protocol-sha256", input.protocol_sha256);
      if (deep && !vector) args.push("--deep-offset");
      if (deep || input.stream_length !== undefined) args.push("--stream-length", String(streamLength));

      // Strictly sanitized child env: NEVER pass BROKER_AUTH_TOKEN into child processes.
      const childEnv: NodeJS.ProcessEnv = {
        PATH: process.env.PATH ?? "/usr/local/bin:/usr/bin:/bin",
        HOME: process.env.HOME ?? "",
        USER: process.env.USER ?? "",
        TMPDIR: process.env.TMPDIR ?? config.tmpLogDir,
        CI: "1",
        NO_COLOR: "1",
        PYTHONUNBUFFERED: "1",
        COLAB_CLI_ASSIGN_RETRIES: "0",
        PRNG_COLAB_BIN: config.colabBin,
      };
      if (input.pmc_range) {
        childEnv.PRNG_PMC_START = String(input.pmc_range.start_pmcid);
        childEnv.PRNG_PMC_END = String(input.pmc_range.end_pmcid);
      }

      const record = yield* ledger.admitJob({ maxCu: input.max_cu, dryRun }, (state, budget) =>
        Effect.gen(function* () {
          // Receipts and hits are keyed by stage, so a new lane must never
          // inherit earlier results or overwrite another lane's evidence.
          const stageUsed = Object.values(state.jobs).some(job =>
            !job.dry_run && job.stage_name === input.stage_name && (deep || job.deep_offset));
          const stageDir = join(config.prngForensicsDir, "results", input.stage_name);
          const stageAvailable = !stageUsed && !(deep && existsSync(stageDir));
          if (!dryRun && !stageAvailable) {
            return yield* Effect.fail(new ValidationError({
              message: "This stage already has a campaign. Choose an unused stage_name.",
            }));
          }
          const startedAt = new Date().toISOString();
          const admission: AdmissionInfo = {
            stage_available: stageAvailable,
            remaining_budget_cu: budget.remaining_budget_cu,
            broker_cap_cu: budget.broker_cap_cu,
            concurrency_guard: {
              max_concurrent_jobs: 1,
              available: budget.active_job === null,
              active_job_id: budget.active_job?.job_id ?? null,
            },
          };
          yield* Effect.try({
            try: () => {
              mkdirSync(config.tmpLogDir, { recursive: true });
              if (dryRun) {
                const summary = redactDeep({ ...plan, entrypoint, scanner, ...admission }, extraSecrets);
                writeFileSync(logPath, `${JSON.stringify(summary)}\nstatus=dry_run_validated (no Colab GPU allocated)\n`,
                  { encoding: "utf8", flag: "wx", mode: 0o600 });
              }
            },
            catch: () => new CommandError({ message: "Could not prepare scan log." }),
          });
          const pid = dryRun ? null : yield* spawner.spawnDetached({
            command: config.pythonBin, args, cwd: config.prngForensicsDir,
            logPath, env: childEnv, manifestFd,
          });
          return {
            ...plan,
            sources,
            admission: dryRun ? admission : undefined,
            job_id: jobId,
            status: dryRun ? "dry_run" : "running",
            pid,
            log_path: logPath,
            cfg_path: cfgPath,
            started_at: startedAt,
            finished_at: dryRun ? startedAt : null,
            cu_spent: dryRun ? 0 : null,
            error: null,
          } satisfies BrokerJobRecord;
        }),
      );
      return {
        ...plan, entrypoint, scanner, ...record.admission,
        job_id: record.job_id,
        status: record.dry_run ? "dry_run" : "running",
        log_summary_path: record.log_path,
      };
    }));

  const getJobStatus: ScanRunnerService["getJobStatus"] = (input) =>
    Effect.gen(function* () {
      const job = yield* ledger.getJob(input.job_id);
      const startMs = Date.parse(job.started_at);
      const endMs = job.finished_at ? Date.parse(job.finished_at) : Date.now();
      const elapsedS =
        Number.isFinite(startMs) && Number.isFinite(endMs)
          ? Math.max(0, Math.round((endMs - startMs) / 1000))
          : 0;

      const tailText = readLogTail(job.log_path);
      const logMetrics = parseLogTailMetrics(tailText, extraSecrets);
      const checkpoint = job.dry_run ? null : readStageJsonFile<StageCheckpointJson>(
        config.prngForensicsDir,
        job.stage_name,
        "checkpoint_status.json",
      );
      const receipt = job.dry_run ? null : readStageJsonFile<StageReceiptJson>(
        config.prngForensicsDir,
        job.stage_name,
        "run_receipt.json",
      );

      const cuSpentEst =
        job.dry_run
          ? 0
          : typeof receipt?.cu_spent === "number" && Number.isFinite(receipt.cu_spent)
            ? Math.round(receipt.cu_spent * 10000) / 10000
            : typeof job.cu_spent === "number" && Number.isFinite(job.cu_spent)
              ? Math.round(job.cu_spent * 10000) / 10000
              : logMetrics.cuSpentEst ?? 0;

      const stageProgress = job.dry_run
        ? "dry_run_validated"
        : checkpoint?.current_phase
          ? String(checkpoint.current_phase)
          : logMetrics.phase
            ? logMetrics.phase
            : job.status === "completed"
              ? "completed"
              : job.status === "failed"
                ? "failed"
                : "initializing";

      const hitsFound =
        typeof checkpoint?.total_hits === "number" && Number.isFinite(checkpoint.total_hits)
          ? checkpoint.total_hits
          : logMetrics.hits ?? 0;

      const rawError =
        job.error ??
        (receipt?.error ? String(receipt.error) : null) ??
        (job.status === "failed" ? logMetrics.errorLine : null);

      const compact = enforceCompactStatusSize(
        redactDeep(
          {
            job_id: job.job_id,
            mode: job.mode ?? "spreadsheet_v1",
            stage_name: job.stage_name,
            status: job.status,
            elapsed_s: elapsedS,
            cu_spent_est: cuSpentEst,
            stage_progress: stageProgress,
            hits_found: hitsFound,
            last_milestone: logMetrics.lastMilestone,
            error_if_any: rawError,
          },
          extraSecrets,
        ),
      );
      return compact;
    });

  return { submitScan, getJobStatus };
}

export const ScanRunnerLive = Layer.effect(
  ScanRunner,
  Effect.gen(function* () {
    const cfg = yield* BrokerConfig;
    const ledger = yield* BrokerLedger;
    return makeScanRunner(cfg, ledger);
  }),
);
