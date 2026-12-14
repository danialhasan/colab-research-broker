import { randomUUID } from "node:crypto";
import { Cause, Effect, Exit, Option, Schema } from "effect";
import { BrokerConfig } from "./config.js";
import { ColabCli } from "./colab.js";
import { DossierReader } from "./dossier.js";
import { type BrokerError, ValidationError } from "./errors.js";
import { BrokerLedger } from "./ledger.js";
import { redactDeep, redactSecrets } from "./redaction.js";
import { ScanRunner } from "./runner.js";
import {
  ALLOWLISTED_ENGINE_SETS,
  ALLOWLISTED_PRNG_ENGINES,
  ALLOWLISTED_RECIPE_HOSTS,
  ALLOWLISTED_SEED_TIERS,
  ALLOWLISTED_SOURCES,
  BudgetStatusInputSchema,
  GetDossierInputSchema,
  JobStatusInputSchema,
  MANIFEST_ID,
  MAX_STREAM_LENGTH,
  MIN_STREAM_LENGTH,
  PER_JOB_MAX_CU,
  PER_JOB_MIN_CU,
  SCAN_MODES,
  SHA256,
  SPREADSHEET_SOURCES,
  SubmitScanInputSchema,
  VECTOR_SOURCES,
  VerifyRecipeInputSchema,
} from "./schema.js";
import { RecipeVerifier } from "./verifier.js";

export const SUPPORTED_PROTOCOL_VERSIONS = ["2025-03-26", "2024-11-05"] as const;
export const DEFAULT_PROTOCOL_VERSION = "2025-03-26";

export type BrokerServices =
  | BrokerConfig
  | BrokerLedger
  | ColabCli
  | ScanRunner
  | DossierReader
  | RecipeVerifier;

export const MCP_TOOLS = [
  {
    name: "lab_budget_status",
    description:
      "Read live Google Colab compute-unit balance, active server sessions, broker spend ledger, hard CU cap, remaining budget, and any active GPU scan job.",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "lab_submit_scan",
    description:
      "Submit a spreadsheet or vector PDF scan with a 100 CU per-job limit, remaining global cap and one active job. Use dry_run=true to inspect the plan without allocating a GPU.",
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      properties: {
        mode: { type: "string", enum: SCAN_MODES, default: "spreadsheet_v1" },
        deep_offset: {
          type: "boolean",
          description: "Select the deep-offset scanner. Defaults to false for spreadsheets and is always true for PDF geometry.",
        },
        stream_length: {
          type: "integer", minimum: MIN_STREAM_LENGTH, maximum: MAX_STREAM_LENGTH,
          description: "Draws per stream. Defaults to 4096 or 2097152 with deep offset.",
        },
        manifest_id: {
          type: "string", pattern: MANIFEST_ID.source,
          description: "Registered PDF feature manifest. Supply manifest_sha256 and omit sources.",
        },
        manifest_sha256: { type: "string", pattern: SHA256.source },
        protocol_sha256: {
          type: "string", pattern: SHA256.source,
          description: "Optional caller-declared PDF protocol digest.",
        },
        stage_name: {
          type: "string",
          pattern: "^[a-z0-9_-]{3,40}$",
          description: "Safe stage slug (3-40 lowercase letters, digits, underscores, or hyphens).",
        },
        sources: {
          type: "array",
          minItems: 1,
          maxItems: SPREADSHEET_SOURCES.length,
          items: {
            type: "string",
            enum: [...ALLOWLISTED_SOURCES],
          },
          description: "Supply limit_per_source. Only *_vector sources are valid for pdf_vector_v1.",
        },
        pmc_range: {
          type: "object",
          properties: {
            start_pmcid: {
              oneOf: [
                { type: "integer", minimum: 1000000, maximum: 99999999 },
                { type: "string", pattern: "^PMC[0-9]{7,8}$" },
              ],
              description: "Inclusive start PMCID number or PMC-prefixed ID.",
            },
            end_pmcid: {
              oneOf: [
                { type: "integer", minimum: 1000000, maximum: 99999999 },
                { type: "string", pattern: "^PMC[0-9]{7,8}$" },
              ],
              description: "Inclusive end PMCID number or PMC-prefixed ID.",
            },
          },
          required: ["start_pmcid", "end_pmcid"],
          additionalProperties: false,
          description: "Optional PMCID range constraint passed safely to the scan stage.",
        },
        limit_per_source: {
          type: "integer",
          minimum: 1,
          maximum: 5000,
          description: "Maximum papers/datasets per source axis (1..5000).",
        },
        engine_set: {
          type: "string",
          enum: [...ALLOWLISTED_ENGINE_SETS],
          description: "PRNG engine bank preset ('core' or 'extended').",
        },
        seed_tier: {
          type: "string",
          enum: [...ALLOWLISTED_SEED_TIERS],
          description: "Seed bank tier ('tier_smoke', 'tier_common', or 'tier_gpu_wide').",
        },
        max_cu: {
          type: "number",
          minimum: PER_JOB_MIN_CU,
          maximum: PER_JOB_MAX_CU,
          description: "Hard per-job compute-unit cap (0.5..100.0 CU), checked against remaining budget.",
        },
        dry_run: {
          type: "boolean",
          description: "When true, validates schemas and budget without launching a Colab GPU runtime.",
        },
      },
      required: ["stage_name", "engine_set", "seed_tier", "max_cu"],
      oneOf: [
        {
          required: ["sources", "limit_per_source"],
          properties: {
            mode: { const: "spreadsheet_v1" },
            sources: { items: { enum: SPREADSHEET_SOURCES } },
            manifest_id: false, manifest_sha256: false, protocol_sha256: false,
          },
        },
        {
          required: ["mode"],
          properties: {
            mode: { const: "pdf_vector_v1" }, pmc_range: false, deep_offset: { const: true },
            sources: { items: { enum: VECTOR_SOURCES }, maxItems: VECTOR_SOURCES.length },
          },
          oneOf: [
            { required: ["sources", "limit_per_source"], properties: { manifest_id: false, manifest_sha256: false } },
            { required: ["manifest_id", "manifest_sha256"], properties: { sources: false } },
          ],
        },
      ],
      additionalProperties: false,
    },
  },
  {
    name: "lab_job_status",
    description:
      "Return a compact (< 1 KB) status summary for a broker-submitted scan job (status, elapsed seconds, estimated CU spent, stage progress, hits found, last milestone, error).",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {
        job_id: {
          type: "string",
          pattern: "^job_[a-zA-Z0-9_-]{4,64}$",
          description: "Job identifier returned by lab_submit_scan.",
        },
      },
      required: ["job_id"],
      additionalProperties: false,
    },
  },
  {
    name: "lab_get_dossier",
    description:
      "Retrieve a forensic dossier with matched series, PDF geometry and provenance when available, residual statistics, Methods excerpt, Crossref status and disclosure flags.",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {
        doi_or_slug: {
          type: "string",
          minLength: 1,
          maxLength: 180,
          description: "Candidate DOI (e.g. '10.1038/s42003-026-10749-0'), PMCID, or slug (e.g. '10_1038_s42003_026_10749_0').",
        },
        job_id: {
          type: "string",
          pattern: "^job_[a-zA-Z0-9_-]{4,64}$",
          description: "Optional broker job_id to inspect hits produced by a specific scan stage.",
        },
        candidate_index: {
          type: "integer",
          minimum: 0,
          maximum: 500,
          description: "Optional 0-based index into stage hits or triaged candidates.",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "lab_verify_recipe",
    description:
      `Sandboxed pure-math PRNG formula verifier. Downloads a spreadsheet or CSV strictly from allowlisted HTTPS hosts (${ALLOWLISTED_RECIPE_HOSTS.join(", ")}), generates bit-exact PRNG streams, evaluates an AST-validated pure numeric NumPy transform expression in z/i/n (zero imports, zero eval/exec), and returns match accuracy and Pearson correlation.`,
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      properties: {
        source_url_allowlisted: {
          type: "string",
          minLength: 10,
          maxLength: 1000,
          description: `HTTPS source data URL hosted strictly on one of: ${ALLOWLISTED_RECIPE_HOSTS.join(", ")}.`,
        },
        sheet: {
          type: "string",
          maxLength: 120,
          description: "Optional worksheet name for Excel (.xlsx) files.",
        },
        col_or_row_spec: {
          type: "string",
          minLength: 1,
          maxLength: 180,
          description:
            "Series selector: column header ('Child.LPA.Total' or 'col:Accuracy[500:600]'), Excel range ('B2:B221'), 0-based column index ('col_index:2'), or 1-based row ('row:5[1:50]').",
        },
        prng_engine: {
          type: "string",
          enum: [...ALLOWLISTED_PRNG_ENGINES],
          description: "Bit-exact PRNG engine name from prng-forensics/src/generators.py.",
        },
        seed: {
          type: "integer",
          minimum: 0,
          maximum: 4294967295,
          description: "Non-negative integer seed.",
        },
        offset: {
          type: "integer",
          minimum: 0,
          maximum: 100000,
          description: "Starting draw offset into the PRNG stream.",
        },
        transform_expr: {
          type: "string",
          minLength: 1,
          maxLength: 300,
          description:
            "Pure numeric NumPy expression in z (PRNG slice), i (index 0..n-1), n (length), e.g. 'np.clip(10.0 * z + 50.0, 20.0, 80.0)' or 'round(clip(12 * z + 50, 20, 80), 2)'.",
        },
        atol: {
          type: "number",
          minimum: 1e-12,
          maximum: 1.0,
          description: "Optional absolute tolerance for counting matched_cells (default 1e-6).",
        },
      },
      required: [
        "source_url_allowlisted",
        "col_or_row_spec",
        "prng_engine",
        "seed",
        "offset",
        "transform_expr",
      ],
      additionalProperties: false,
    },
  },
] as const;

interface JsonRpcRequest {
  readonly jsonrpc?: unknown;
  readonly id?: string | number | null;
  readonly method?: unknown;
  readonly params?: unknown;
}

export interface McpHttpResponse {
  readonly status: number;
  readonly headers: Record<string, string>;
  readonly body: string | null;
}

function decodeStrict<A, I>(
  schema: Schema.Schema<A, I>,
  input: unknown,
): Effect.Effect<A, ValidationError> {
  return Effect.try({
    try: () => Schema.decodeUnknownSync(schema, { onExcessProperty: "error" })(input),
    catch: (cause) =>
      new ValidationError({
        message: `Invalid arguments: ${cause instanceof Error ? cause.message : String(cause)}`,
      }),
  });
}

function executeTool(
  toolName: string,
  rawArgs: Record<string, unknown>,
): Effect.Effect<unknown, BrokerError, BrokerServices> {
  return Effect.gen(function* () {
    const config = yield* BrokerConfig;
    const extraSecrets = [config.authToken];

    const rawResult = yield* (() => {
      switch (toolName) {
        case "lab_budget_status":
          return Effect.gen(function* () {
            yield* decodeStrict(BudgetStatusInputSchema, rawArgs);
            const colab = yield* ColabCli;
            const ledger = yield* BrokerLedger;
            const [usage, sessions, budget] = yield* Effect.all(
              [colab.getUsage(), colab.getSessions(), ledger.getBudgetSnapshot()],
              { concurrency: 2 },
            );
            return {
              live_balance_cu: usage.live_balance_cu,
              live_usage_rate_cu_per_hr: usage.usage_rate_cu_per_hr,
              live_active_assignments: usage.active_assignments,
              active_sessions: sessions.active_sessions,
              broker_spent_cu: budget.broker_spent_cu,
              broker_reserved_cu: budget.broker_reserved_cu,
              broker_cap_cu: budget.broker_cap_cu,
              remaining_budget_cu: budget.remaining_budget_cu,
              prior_campaign_spent_cu: budget.prior_campaign_spent_cu,
              active_job: budget.active_job,
            };
          });

        case "lab_submit_scan":
          return Effect.gen(function* () {
            const decoded = yield* decodeStrict(SubmitScanInputSchema, rawArgs);
            const runner = yield* ScanRunner;
            return yield* runner.submitScan(decoded);
          });

        case "lab_job_status":
          return Effect.gen(function* () {
            const decoded = yield* decodeStrict(JobStatusInputSchema, rawArgs);
            const runner = yield* ScanRunner;
            return yield* runner.getJobStatus(decoded);
          });

        case "lab_get_dossier":
          return Effect.gen(function* () {
            const decoded = yield* decodeStrict(GetDossierInputSchema, rawArgs);
            const dossier = yield* DossierReader;
            return yield* dossier.getDossier(decoded);
          });

        case "lab_verify_recipe":
          return Effect.gen(function* () {
            const decoded = yield* decodeStrict(VerifyRecipeInputSchema, rawArgs);
            const verifier = yield* RecipeVerifier;
            return yield* verifier.verifyRecipe(decoded);
          });

        default:
          return Effect.fail(new ValidationError({ message: `Unknown tool: ${toolName}` }));
      }
    })();

    return redactDeep(rawResult, extraSecrets);
  });
}

function formatFailureMessage(
  cause: Cause.Cause<BrokerError>,
  extraSecrets: ReadonlyArray<string>,
): string {
  const failure = Cause.failureOption(cause);
  if (Option.isSome(failure)) {
    const err = failure.value;
    return redactSecrets(`[${err._tag}] ${err.message}`, extraSecrets);
  }
  return redactSecrets(Cause.pretty(cause), extraSecrets).slice(0, 400);
}

function negotiateProtocolVersion(params: unknown): string {
  if (params && typeof params === "object" && !Array.isArray(params)) {
    const requested = (params as Record<string, unknown>).protocolVersion;
    if (
      typeof requested === "string" &&
      (SUPPORTED_PROTOCOL_VERSIONS as ReadonlyArray<string>).includes(requested)
    ) {
      return requested;
    }
  }
  return DEFAULT_PROTOCOL_VERSION;
}

function jsonResponse(
  payload: unknown,
  status = 200,
  extraHeaders: Record<string, string> = {},
): McpHttpResponse {
  return {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...extraHeaders,
    },
    body: JSON.stringify(payload),
  };
}

export function handleMcpHttpRequest(input: {
  readonly method: string;
  readonly scopes?: readonly string[];
  readonly acceptHeader?: string;
  readonly sessionIdHeader?: string;
  readonly rawBody?: string;
}): Effect.Effect<McpHttpResponse, never, BrokerServices> {
  return Effect.gen(function* () {
    const config = yield* BrokerConfig;
    const extraSecrets = [config.authToken];
    const methodUpper = input.method.toUpperCase();
    const permitted = (name: string) =>
      !input.scopes || input.scopes.includes(name === "lab_submit_scan" ? "research:run" : "research:read");
    const tools = MCP_TOOLS.filter(tool => permitted(tool.name));

    if (methodUpper === "DELETE") {
      return {
        status: 204,
        headers: { "Cache-Control": "no-store" },
        body: null,
      };
    }

    if (methodUpper === "GET") {
      const accept = (input.acceptHeader ?? "").toLowerCase();
      if (accept.includes("text/event-stream") && !accept.includes("application/json")) {
        return {
          status: 405,
          headers: {
            Allow: "POST, DELETE, GET",
            "Cache-Control": "no-store",
          },
          body: null,
        };
      }
      return jsonResponse({
        name: "colab-research-broker",
        version: "0.1.0",
        transport: "streamable-http",
        protocolVersion: DEFAULT_PROTOCOL_VERSION,
        supportedProtocolVersions: SUPPORTED_PROTOCOL_VERSIONS,
        tools: tools.map((t) => t.name),
      });
    }

    if (methodUpper !== "POST") {
      return jsonResponse(
        {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32600, message: `Unsupported HTTP method: ${methodUpper}` },
        },
        405,
        { Allow: "POST, GET, DELETE" },
      );
    }

    let parsed: JsonRpcRequest;
    try {
      const candidate = JSON.parse(input.rawBody ?? "") as unknown;
      if (!candidate || typeof candidate !== "object" || Array.isArray(candidate)) {
        return jsonResponse(
          {
            jsonrpc: "2.0",
            id: null,
            error: { code: -32600, message: "Invalid JSON-RPC request object" },
          },
          400,
        );
      }
      parsed = candidate as JsonRpcRequest;
    } catch {
      return jsonResponse(
        { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } },
        400,
      );
    }

    const id =
      typeof parsed.id === "string" || typeof parsed.id === "number" || parsed.id === null
        ? parsed.id
        : null;
    const rpcMethod = typeof parsed.method === "string" ? parsed.method : "";
    const sessionHeader = input.sessionIdHeader?.trim() || undefined;
    const responseHeaders: Record<string, string> = {};
    if (sessionHeader) {
      responseHeaders["Mcp-Session-Id"] = sessionHeader;
    }

    if (rpcMethod === "notifications/initialized" || rpcMethod.startsWith("notifications/")) {
      return {
        status: 202,
        headers: { "Cache-Control": "no-store", ...responseHeaders },
        body: null,
      };
    }

    if (rpcMethod === "ping") {
      return jsonResponse({ jsonrpc: "2.0", id, result: {} }, 200, responseHeaders);
    }

    if (rpcMethod === "initialize") {
      const negotiated = negotiateProtocolVersion(parsed.params);
      const newSessionId = sessionHeader ?? randomUUID();
      return jsonResponse(
        {
          jsonrpc: "2.0",
          id,
          result: {
            protocolVersion: negotiated,
            capabilities: { tools: { listChanged: false } },
            serverInfo: {
              name: "colab-research-broker",
              version: "0.1.0",
            },
            instructions:
              "Credential-isolated GPU forensic research broker for prng-forensics. Check lab_budget_status before launching scans, inspect receipts with lab_get_dossier, verify nonlinear or clipped formulas live via lab_verify_recipe, and track bounded Colab GPU stages with lab_submit_scan and lab_job_status.",
          },
        },
        200,
        {
          "Mcp-Session-Id": newSessionId,
          "MCP-Protocol-Version": negotiated,
        },
      );
    }

    if (rpcMethod === "tools/list") {
      return jsonResponse(
        {
          jsonrpc: "2.0",
          id,
          result: { tools },
        },
        200,
        responseHeaders,
      );
    }

    if (rpcMethod === "tools/call") {
      const paramsObj =
        parsed.params && typeof parsed.params === "object" && !Array.isArray(parsed.params)
          ? (parsed.params as Record<string, unknown>)
          : {};
      const toolName = typeof paramsObj.name === "string" ? paramsObj.name : "";
      if (!permitted(toolName)) {
        return jsonResponse(
          { jsonrpc: "2.0", id, error: { code: -32000, message: "Insufficient scope." } },
          403,
          { ...responseHeaders, "WWW-Authenticate": 'Bearer error="insufficient_scope"' },
        );
      }
      const toolArgs =
        paramsObj.arguments &&
        typeof paramsObj.arguments === "object" &&
        !Array.isArray(paramsObj.arguments)
          ? (paramsObj.arguments as Record<string, unknown>)
          : {};

      const exit = yield* Effect.exit(executeTool(toolName, toolArgs));
      if (Exit.isFailure(exit)) {
        const msg = formatFailureMessage(exit.cause, extraSecrets);
        return jsonResponse(
          {
            jsonrpc: "2.0",
            id,
            result: {
              isError: true,
              content: [{ type: "text", text: msg }],
            },
          },
          200,
          responseHeaders,
        );
      }

      const serialized = redactSecrets(JSON.stringify(exit.value, null, 2), extraSecrets);
      return jsonResponse(
        {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: serialized }],
          },
        },
        200,
        responseHeaders,
      );
    }

    return jsonResponse(
      {
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `Method not found: ${rpcMethod}` },
      },
      200,
      responseHeaders,
    );
  });
}
