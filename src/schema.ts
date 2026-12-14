import { Schema } from "effect";

export const SCAN_MODES = ["spreadsheet_v1", "pdf_vector_v1"] as const;
export type ScanMode = (typeof SCAN_MODES)[number];
export const MIN_STREAM_LENGTH = 4096;
export const MAX_STREAM_LENGTH = 2_097_152;
export const MANIFEST_ID = /^[a-z0-9_-]{3,64}$/;
export const SHA256 = /^[a-f0-9]{64}$/;

export const SPREADSHEET_SOURCES = [
  "pmc_recent",
  "pmc_tail",
  "plos_recent",
  "zenodo",
  "dataverse",
  "figshare",
] as const;

export const VECTOR_SOURCES = [
  "arxiv_vector", "biorxiv_vector", "natcomms_vector", "elife_vector",
] as const;
export const ALLOWLISTED_SOURCES = [...SPREADSHEET_SOURCES, ...VECTOR_SOURCES] as const;

export type AllowlistedSource = (typeof ALLOWLISTED_SOURCES)[number];

export const ALLOWLISTED_ENGINE_SETS = ["core", "extended"] as const;
export type AllowlistedEngineSet = (typeof ALLOWLISTED_ENGINE_SETS)[number];

export const ALLOWLISTED_SEED_TIERS = [
  "tier_smoke",
  "tier_common",
  "tier_gpu_wide",
] as const;
export type AllowlistedSeedTier = (typeof ALLOWLISTED_SEED_TIERS)[number];

export const ALLOWLISTED_PRNG_ENGINES = [
  "numpy_mt19937_randn",
  "numpy_mt19937_rand",
  "numpy_pcg64_normal",
  "numpy_pcg64_uniform",
  "numpy_gen_mt19937_normal",
  "matlab_mt19937_randn",
  "matlab_mt19937_rand",
  "r_mt19937_rnorm",
  "r_mt19937_runif",
  "python_random_gauss",
  "python_random_random",
  "python_random_normalvariate",
  "torch_cpu_randn",
  "torch_cpu_rand",
  "torch_cpu_randn_f64",
  "torch_cpu_rand_f64",
  "torch_cpu_randn_scalar",
  "java_random_gaussian",
  "java_random_double",
] as const;
export type AllowlistedPrngEngine = (typeof ALLOWLISTED_PRNG_ENGINES)[number];

export const ALLOWLISTED_RECIPE_HOSTS = [
  "pmc-oa-opendata.s3.amazonaws.com",
  "static-content.springer.com",
  "zenodo.org",
  "figshare.com",
  "dataverse.harvard.edu",
  "journals.plos.org",
] as const;

export const PER_JOB_MIN_CU = 0.5;
export const PER_JOB_MAX_CU = 100.0;
export const DEFAULT_GLOBAL_REMAINING_CAP_CU = 1588.65;

export const BudgetStatusInputSchema = Schema.Struct({});
export type BudgetStatusInput = Schema.Schema.Type<typeof BudgetStatusInputSchema>;

const PmcIdNumberSchema = Schema.Union(
  Schema.Int.pipe(Schema.between(1_000_000, 99_999_999)),
  Schema.String.pipe(
    Schema.pattern(/^PMC\d{7,8}$/i),
    Schema.transform(Schema.Int, {
      decode: (s) => Number.parseInt(s.slice(3), 10),
      encode: (n) => `PMC${n}`,
    }),
  ),
);

export const PmcRangeSchema = Schema.Struct({
  start_pmcid: PmcIdNumberSchema,
  end_pmcid: PmcIdNumberSchema,
}).pipe(
  Schema.filter((r) => r.start_pmcid <= r.end_pmcid, {
    message: () => "pmc_range.start_pmcid must be <= pmc_range.end_pmcid",
  }),
);
export type PmcRange = Schema.Schema.Type<typeof PmcRangeSchema>;

const HashSchema = Schema.String.pipe(Schema.pattern(SHA256));
export const SubmitScanInputSchema = Schema.Struct({
  mode: Schema.optionalWith(Schema.Literal(...SCAN_MODES), { default: () => "spreadsheet_v1" as const }),
  stage_name: Schema.String.pipe(
    Schema.pattern(/^[a-z0-9_-]{3,40}$/, {
      message: () => "stage_name must match ^[a-z0-9_-]{3,40}$",
    }),
  ),
  sources: Schema.optional(Schema.Array(Schema.Literal(...ALLOWLISTED_SOURCES)).pipe(
    Schema.minItems(1),
    Schema.maxItems(SPREADSHEET_SOURCES.length),
  )),
  manifest_id: Schema.optional(Schema.String.pipe(Schema.pattern(MANIFEST_ID))),
  manifest_sha256: Schema.optional(HashSchema),
  protocol_sha256: Schema.optional(HashSchema),
  deep_offset: Schema.optional(Schema.Boolean),
  stream_length: Schema.optional(Schema.Int.pipe(Schema.between(MIN_STREAM_LENGTH, MAX_STREAM_LENGTH))),
  pmc_range: Schema.optional(PmcRangeSchema),
  limit_per_source: Schema.optional(Schema.Int.pipe(Schema.between(1, 5000))),
  engine_set: Schema.Literal(...ALLOWLISTED_ENGINE_SETS),
  seed_tier: Schema.Literal(...ALLOWLISTED_SEED_TIERS),
  max_cu: Schema.Number.pipe(
    Schema.finite(),
    Schema.between(PER_JOB_MIN_CU, PER_JOB_MAX_CU),
  ),
  dry_run: Schema.optional(Schema.Boolean),
}).pipe(Schema.filter((input) => {
  const vector = input.mode === "pdf_vector_v1";
  const allowed: readonly string[] = vector ? VECTOR_SOURCES : SPREADSHEET_SOURCES;
  if (input.sources && (input.sources.length > allowed.length ||
      input.sources.some(source => !allowed.includes(source)))) {
    return `Invalid sources for ${input.mode}. Choose from ${allowed.join(", ")}.`;
  }
  const hasManifest = input.manifest_id !== undefined || input.manifest_sha256 !== undefined;
  if (!vector && (hasManifest || input.protocol_sha256 !== undefined)) {
    return "Manifest and protocol fields require pdf_vector_v1.";
  }
  if (vector && input.pmc_range) return "pmc_range requires spreadsheet_v1.";
  if (vector && input.deep_offset === false) return "PDF geometry requires the deep-offset scanner.";
  if (hasManifest) {
    if (!input.manifest_id || !input.manifest_sha256 || input.sources) {
      return "Provide both manifest_id and manifest_sha256 without sources.";
    }
  } else if (!input.sources || input.limit_per_source === undefined) {
    return "Provide sources and limit_per_source for source-based scans.";
  }
  return true;
}));
// Direct runner clients can also omit mode, as they did before versioned scans.
export type SubmitScanInput = Omit<Schema.Schema.Type<typeof SubmitScanInputSchema>, "mode"> & {
  readonly mode?: ScanMode;
};

export const JobStatusInputSchema = Schema.Struct({
  job_id: Schema.String.pipe(
    Schema.pattern(/^job_[a-zA-Z0-9_-]{4,64}$/, {
      message: () => "job_id must match ^job_[a-zA-Z0-9_-]{4,64}$",
    }),
  ),
});
export type JobStatusInput = Schema.Schema.Type<typeof JobStatusInputSchema>;

export const GetDossierInputSchema = Schema.Struct({
  doi_or_slug: Schema.optional(
    Schema.String.pipe(Schema.minLength(1), Schema.maxLength(180)),
  ),
  job_id: Schema.optional(
    Schema.String.pipe(Schema.pattern(/^job_[a-zA-Z0-9_-]{4,64}$/)),
  ),
  candidate_index: Schema.optional(Schema.Int.pipe(Schema.between(0, 500))),
}).pipe(
  Schema.filter(
    (v) =>
      Boolean(v.doi_or_slug && v.doi_or_slug.trim().length > 0) ||
      Boolean(v.job_id) ||
      v.candidate_index !== undefined,
    {
      message: () => "Provide doi_or_slug, or job_id, or candidate_index.",
    },
  ),
);
export type GetDossierInput = Schema.Schema.Type<typeof GetDossierInputSchema>;

export const VerifyRecipeInputSchema = Schema.Struct({
  source_url_allowlisted: Schema.String.pipe(
    Schema.minLength(10),
    Schema.maxLength(1000),
  ),
  sheet: Schema.optional(Schema.String.pipe(Schema.maxLength(120))),
  col_or_row_spec: Schema.String.pipe(Schema.minLength(1), Schema.maxLength(180)),
  prng_engine: Schema.Literal(...ALLOWLISTED_PRNG_ENGINES),
  seed: Schema.Int.pipe(Schema.between(0, 4_294_967_295)),
  offset: Schema.Int.pipe(Schema.between(0, 100_000)),
  transform_expr: Schema.String.pipe(Schema.minLength(1), Schema.maxLength(300)),
  atol: Schema.optional(
    Schema.Number.pipe(Schema.finite(), Schema.between(1e-12, 1.0)),
  ),
});
export type VerifyRecipeInput = Schema.Schema.Type<typeof VerifyRecipeInputSchema>;

export type JobLifecycleStatus = "running" | "completed" | "failed" | "dry_run";

export interface AdmissionInfo {
  readonly stage_available: boolean;
  readonly remaining_budget_cu: number;
  readonly broker_cap_cu: number;
  readonly concurrency_guard: {
    readonly max_concurrent_jobs: 1;
    readonly available: boolean;
    readonly active_job_id: string | null;
  };
}

export interface BrokerJobRecord {
  readonly admission?: AdmissionInfo;
  readonly job_id: string;
  readonly stage_name: string;
  readonly sources: ReadonlyArray<AllowlistedSource>;
  readonly pmc_range?: { readonly start_pmcid: number; readonly end_pmcid: number };
  readonly mode?: ScanMode;
  readonly deep_offset?: boolean;
  readonly stream_length?: number;
  readonly manifest_id?: string;
  readonly manifest_sha256?: string;
  readonly protocol_sha256?: string;
  readonly limit_per_source?: number;
  readonly engine_set: AllowlistedEngineSet;
  readonly seed_tier: AllowlistedSeedTier;
  readonly max_cu: number;
  readonly dry_run: boolean;
  readonly status: JobLifecycleStatus;
  readonly pid: number | null;
  readonly log_path: string;
  readonly cfg_path: string;
  readonly started_at: string;
  readonly finished_at: string | null;
  readonly cu_spent: number | null;
  readonly error: string | null;
}

export interface BrokerState {
  readonly version: number;
  readonly created_at: string;
  readonly updated_at: string;
  readonly broker_spent_cu: number;
  readonly active_job_id: string | null;
  readonly jobs: Record<string, BrokerJobRecord>;
}
