import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join, resolve, sep } from "node:path";
import { Context, Effect, Layer } from "effect";
import { BrokerConfig, type BrokerConfigData } from "./config.js";
import {
  BudgetExceededError,
  ConcurrencyLimitError,
  NotFoundError,
  StorageError,
} from "./errors.js";
import { redactDeep } from "./redaction.js";
import type { BrokerJobRecord, BrokerState } from "./schema.js";

export interface BudgetSnapshot {
  readonly broker_spent_cu: number;
  readonly broker_reserved_cu: number;
  readonly broker_cap_cu: number;
  readonly remaining_budget_cu: number;
  readonly prior_campaign_spent_cu: number;
  readonly active_job: {
    readonly job_id: string;
    readonly stage_name: string;
    readonly max_cu: number;
    readonly started_at: string;
    readonly status: string;
  } | null;
}

export interface BrokerLedgerService {
  readonly getState: () => Effect.Effect<BrokerState, StorageError>;
  readonly getBudgetSnapshot: () => Effect.Effect<BudgetSnapshot, StorageError>;
  readonly getJob: (jobId: string) => Effect.Effect<BrokerJobRecord, NotFoundError | StorageError>;
  readonly admitJob: <E>(
    opts: { readonly maxCu: number; readonly dryRun: boolean },
    createJob: (state: BrokerState, budget: BudgetSnapshot) => Effect.Effect<BrokerJobRecord, E>,
  ) => Effect.Effect<
    BrokerJobRecord,
    E | BudgetExceededError | ConcurrencyLimitError | StorageError
  >;
  readonly updateJob: (
    jobId: string,
    updater: (job: BrokerJobRecord) => BrokerJobRecord,
  ) => Effect.Effect<BrokerJobRecord, NotFoundError | StorageError>;
}

export class BrokerLedger extends Context.Tag("colab-research-broker/BrokerLedger")<
  BrokerLedger,
  BrokerLedgerService
>() {}

function round4(n: number): number {
  return Math.round(n * 10_000) / 10_000;
}

function nowIso(): string {
  return new Date().toISOString();
}

function emptyState(): BrokerState {
  const now = nowIso();
  return {
    version: 1,
    created_at: now,
    updated_at: now,
    broker_spent_cu: 0,
    active_job_id: null,
    jobs: {},
  };
}

export function isProcessAlive(pid: number | null): boolean {
  if (pid === null || !Number.isInteger(pid) || pid <= 0) {
    return false;
  }
  try {
    process.kill(pid, 0);
    return true;
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException)?.code;
    // EPERM means process exists but owned by another user; ESRCH means dead.
    return code === "EPERM";
  }
}

interface StageRunReceipt {
  readonly cu_spent?: number | null;
  readonly finished_utc?: string | null;
  readonly error?: string | null;
  readonly remote_exec?: {
    readonly exit_code?: number | null;
    readonly deadlock_detected?: boolean;
    readonly budget_stopped?: boolean;
  } | null;
}

function readStageReceipt(prngForensicsDir: string, stageName: string): StageRunReceipt | null {
  if (!/^[a-z0-9_-]{3,40}$/.test(stageName)) {
    return null;
  }
  const resultsRoot = resolve(prngForensicsDir, "results");
  const candidate = resolve(resultsRoot, stageName, "run_receipt.json");
  if (!candidate.startsWith(resultsRoot + sep) || !existsSync(candidate)) {
    return null;
  }
  try {
    const raw = JSON.parse(readFileSync(candidate, "utf8")) as StageRunReceipt;
    return raw && typeof raw === "object" ? raw : null;
  } catch {
    return null;
  }
}

export function readPriorCampaignSpentCu(prngForensicsDir: string): number {
  const ledgerPath = join(prngForensicsDir, "results", "experiment_ledger.json");
  if (!existsSync(ledgerPath)) {
    return 0;
  }
  try {
    const raw = JSON.parse(readFileSync(ledgerPath, "utf8")) as {
      cumulative_cu_spent?: unknown;
    };
    const spent = Number(raw?.cumulative_cu_spent);
    return Number.isFinite(spent) && spent >= 0 ? round4(spent) : 0;
  } catch {
    return 0;
  }
}

function readStateFileSync(statePath: string): BrokerState {
  if (!existsSync(statePath)) {
    return emptyState();
  }
  const raw = readFileSync(statePath, "utf8");
  const parsed = JSON.parse(raw) as Partial<BrokerState>;
  const jobs = parsed.jobs && typeof parsed.jobs === "object" ? parsed.jobs : {};
  return {
    version: typeof parsed.version === "number" ? parsed.version : 1,
    created_at: typeof parsed.created_at === "string" ? parsed.created_at : nowIso(),
    updated_at: typeof parsed.updated_at === "string" ? parsed.updated_at : nowIso(),
    broker_spent_cu:
      typeof parsed.broker_spent_cu === "number" && Number.isFinite(parsed.broker_spent_cu)
        ? round4(parsed.broker_spent_cu)
        : 0,
    active_job_id: typeof parsed.active_job_id === "string" ? parsed.active_job_id : null,
    jobs: jobs as Record<string, BrokerJobRecord>,
  };
}

function writeStateFileAtomicSync(
  statePath: string,
  state: BrokerState,
  extraSecrets: ReadonlyArray<string>,
): void {
  const dir = dirname(statePath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const sanitized = redactDeep(state, extraSecrets);
  const tmpPath = `${statePath}.${process.pid}.${Date.now()}.tmp`;
  writeFileSync(tmpPath, `${JSON.stringify(sanitized, null, 2)}\n`, {
    encoding: "utf8",
    mode: 0o600,
  });
  renameSync(tmpPath, statePath);
}

function computeBrokerSpentCu(jobs: Record<string, BrokerJobRecord>): number {
  let total = 0;
  for (const job of Object.values(jobs)) {
    if (job.dry_run) continue;
    if (job.status === "completed" || job.status === "failed") {
      const spent = job.cu_spent;
      if (typeof spent === "number" && Number.isFinite(spent) && spent >= 0) {
        total += spent;
      }
    }
  }
  return round4(total);
}

function computeReservedCu(state: BrokerState): number {
  if (!state.active_job_id) return 0;
  const active = state.jobs[state.active_job_id];
  if (!active || active.dry_run || active.status !== "running") return 0;
  return round4(active.max_cu);
}

function reconcileStateSync(
  state: BrokerState,
  config: BrokerConfigData,
  pidAliveCheck: (pid: number | null) => boolean,
): { readonly state: BrokerState; readonly mutated: boolean } {
  let mutated = false;
  const nextJobs: Record<string, BrokerJobRecord> = { ...state.jobs };
  let activeJobId = state.active_job_id;

  for (const [id, job] of Object.entries(nextJobs)) {
    if (job.status !== "running" || job.dry_run) {
      continue;
    }
    if (pidAliveCheck(job.pid)) {
      continue;
    }
    // Process is no longer alive: reconcile against run_receipt.json
    const receipt = readStageReceipt(config.prngForensicsDir, job.stage_name);
    const exitCode = receipt?.remote_exec?.exit_code;
    const receiptSpent =
      typeof receipt?.cu_spent === "number" && Number.isFinite(receipt.cu_spent)
        ? round4(Math.max(0, receipt.cu_spent))
        : null;
    const succeeded =
      receipt !== null &&
      !receipt.error &&
      (exitCode === 0 || exitCode === null || exitCode === undefined);

    const reconciledJob: BrokerJobRecord = {
      ...job,
      status: succeeded ? "completed" : "failed",
      finished_at: receipt?.finished_utc ?? nowIso(),
      cu_spent: receiptSpent ?? job.cu_spent ?? 0,
      error: succeeded
        ? null
        : receipt?.error
          ? String(receipt.error).slice(0, 240)
          : exitCode !== undefined && exitCode !== null
            ? `Process exited with code ${exitCode}`
            : "Job process exited without a completion receipt.",
    };
    nextJobs[id] = reconciledJob;
    if (activeJobId === id) {
      activeJobId = null;
    }
    mutated = true;
  }

  if (activeJobId !== null) {
    const active = nextJobs[activeJobId];
    if (!active || active.status !== "running" || active.dry_run) {
      activeJobId = null;
      mutated = true;
    }
  }

  const brokerSpentCu = computeBrokerSpentCu(nextJobs);
  if (brokerSpentCu !== state.broker_spent_cu) {
    mutated = true;
  }

  if (!mutated) {
    return { state, mutated: false };
  }

  return {
    mutated: true,
    state: {
      ...state,
      updated_at: nowIso(),
      broker_spent_cu: brokerSpentCu,
      active_job_id: activeJobId,
      jobs: nextJobs,
    },
  };
}

export function makeBrokerLedger(
  config: BrokerConfigData,
  pidAliveCheck: (pid: number | null) => boolean = isProcessAlive,
): Effect.Effect<BrokerLedgerService> {
  return Effect.gen(function* () {
    const semaphore = yield* Effect.makeSemaphore(1);
    const extraSecrets = [config.authToken];

    const loadReconciledUnlocked = (): Effect.Effect<BrokerState, StorageError> =>
      Effect.try({
        try: () => {
          const loaded = readStateFileSync(config.statePath);
          const { state, mutated } = reconcileStateSync(loaded, config, pidAliveCheck);
          if (mutated) {
            writeStateFileAtomicSync(config.statePath, state, extraSecrets);
          }
          return state;
        },
        catch: (cause) =>
          new StorageError({
            message: `Failed to read/reconcile broker state: ${
              cause instanceof Error ? cause.message : String(cause)
            }`,
          }),
      });

    const saveUnlocked = (state: BrokerState): Effect.Effect<void, StorageError> =>
      Effect.try({
        try: () => {
          writeStateFileAtomicSync(config.statePath, state, extraSecrets);
        },
        catch: (cause) =>
          new StorageError({
            message: `Failed to persist broker state: ${
              cause instanceof Error ? cause.message : String(cause)
            }`,
          }),
      });

    const buildBudgetSnapshot = (state: BrokerState): BudgetSnapshot => {
      const reserved = computeReservedCu(state);
      const spent = round4(state.broker_spent_cu);
      const cap = round4(config.globalCuCap);
      const remaining = round4(Math.max(0, cap - spent - reserved));
      const active = state.active_job_id ? state.jobs[state.active_job_id] : undefined;
      return {
        broker_spent_cu: spent,
        broker_reserved_cu: reserved,
        broker_cap_cu: cap,
        remaining_budget_cu: remaining,
        prior_campaign_spent_cu: readPriorCampaignSpentCu(config.prngForensicsDir),
        active_job:
          active && active.status === "running"
            ? {
                job_id: active.job_id,
                stage_name: active.stage_name,
                max_cu: active.max_cu,
                started_at: active.started_at,
                status: active.status,
              }
            : null,
      };
    };

    const getState = (): Effect.Effect<BrokerState, StorageError> =>
      semaphore.withPermits(1)(loadReconciledUnlocked());

    const getBudgetSnapshot = (): Effect.Effect<BudgetSnapshot, StorageError> =>
      semaphore.withPermits(1)(
        Effect.map(loadReconciledUnlocked(), (state) => buildBudgetSnapshot(state)),
      );

    const getJob = (
      jobId: string,
    ): Effect.Effect<BrokerJobRecord, NotFoundError | StorageError> =>
      semaphore.withPermits(1)(
        Effect.gen(function* () {
          const state = yield* loadReconciledUnlocked();
          const job = state.jobs[jobId];
          if (!job) {
            return yield* Effect.fail(new NotFoundError({ message: `Unknown job_id: ${jobId}` }));
          }
          return job;
        }),
      );

    const admitJob = <E>(
      opts: { readonly maxCu: number; readonly dryRun: boolean },
      createJob: (state: BrokerState, budget: BudgetSnapshot) => Effect.Effect<BrokerJobRecord, E>,
    ): Effect.Effect<
      BrokerJobRecord,
      E | BudgetExceededError | ConcurrencyLimitError | StorageError
    > =>
      semaphore.withPermits(1)(
        Effect.gen(function* () {
          const state = yield* loadReconciledUnlocked();
          const snap = buildBudgetSnapshot(state);

          // Hard per-job cap circuit breaker
          if (opts.maxCu > config.perJobMaxCu) {
            return yield* Effect.fail(
              new BudgetExceededError({
                message: `Requested max_cu (${opts.maxCu}) exceeds per-job hard cap (${config.perJobMaxCu} CU).`,
                requestedCu: opts.maxCu,
                remainingCu: snap.remaining_budget_cu,
                perJobCapCu: config.perJobMaxCu,
              }),
            );
          }

          // Hard global remaining cap circuit breaker
          if (opts.maxCu > snap.remaining_budget_cu) {
            return yield* Effect.fail(
              new BudgetExceededError({
                message: `Requested max_cu (${opts.maxCu} CU) exceeds remaining broker budget (${snap.remaining_budget_cu} CU of ${snap.broker_cap_cu} CU cap).`,
                requestedCu: opts.maxCu,
                remainingCu: snap.remaining_budget_cu,
                perJobCapCu: config.perJobMaxCu,
              }),
            );
          }

          // Hard concurrency = 1 lock (applies to real GPU launches)
          if (!opts.dryRun && snap.active_job !== null) {
            return yield* Effect.fail(
              new ConcurrencyLimitError({
                message: `Concurrency limit (max 1 active Colab GPU job) reached: job '${snap.active_job.job_id}' (stage '${snap.active_job.stage_name}') is already running.`,
                activeJobId: snap.active_job.job_id,
              }),
            );
          }

          const record = yield* createJob(state, snap);
          const nextJobs = { ...state.jobs, [record.job_id]: record };
          const nextState: BrokerState = {
            ...state,
            updated_at: nowIso(),
            active_job_id: record.dry_run
              ? state.active_job_id
              : record.status === "running"
                ? record.job_id
                : state.active_job_id,
            broker_spent_cu: computeBrokerSpentCu(nextJobs),
            jobs: nextJobs,
          };
          yield* saveUnlocked(nextState);
          return record;
        }),
      );

    const updateJob = (
      jobId: string,
      updater: (job: BrokerJobRecord) => BrokerJobRecord,
    ): Effect.Effect<BrokerJobRecord, NotFoundError | StorageError> =>
      semaphore.withPermits(1)(
        Effect.gen(function* () {
          const state = yield* loadReconciledUnlocked();
          const existing = state.jobs[jobId];
          if (!existing) {
            return yield* Effect.fail(new NotFoundError({ message: `Unknown job_id: ${jobId}` }));
          }
          const updated = updater(existing);
          const nextJobs = { ...state.jobs, [jobId]: updated };
          const nextActive =
            state.active_job_id === jobId && updated.status !== "running"
              ? null
              : state.active_job_id;
          const nextState: BrokerState = {
            ...state,
            updated_at: nowIso(),
            active_job_id: nextActive,
            broker_spent_cu: computeBrokerSpentCu(nextJobs),
            jobs: nextJobs,
          };
          yield* saveUnlocked(nextState);
          return updated;
        }),
      );

    return {
      getState,
      getBudgetSnapshot,
      getJob,
      admitJob,
      updateJob,
    };
  });
}

export const BrokerLedgerLive = Layer.effect(
  BrokerLedger,
  Effect.flatMap(BrokerConfig, (cfg) => makeBrokerLedger(cfg)),
);
