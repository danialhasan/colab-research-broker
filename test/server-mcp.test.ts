import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Effect, Layer } from "effect";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ColabCli, type ColabCliService } from "../src/colab.js";
import { BrokerConfig, type BrokerConfigData, detectPythonBinary } from "../src/config.js";
import { DossierReaderLive } from "../src/dossier.js";
import { BrokerLedger, makeBrokerLedger } from "../src/ledger.js";
import { type BrokerServices } from "../src/mcp.js";
import { type ProcessSpawner, ScanRunner, makeScanRunner } from "../src/runner.js";
import type { RunningBrokerServer } from "../src/server.js";
import { brokerFetch as fetch, startTestBroker } from "./http.js";
import { RecipeVerifierLive } from "../src/verifier.js";

const TEST_TOKEN = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

function writeForensicsFixture(root: string): void {
  const cache = join(root, "results", "triage_cache");
  mkdirSync(cache, { recursive: true });
  mkdirSync(join(root, "audit"));
  writeFileSync(join(root, "results", "experiment_ledger.json"), JSON.stringify({
    cumulative_cu_spent: 11.35,
  }));
  writeFileSync(join(root, "audit", "verified_findings.json"), JSON.stringify({
    verified_findings: [
      {
        slug: "10_0000_fixture_one",
        doi: "10.0000/fixture-one",
        pmcid: "PMC100001",
        audit_verdict: "verified_net_new_undisclosed",
        blacklight_overlap: false,
        headline_series: { column: "sample", log10_p_adj_scanner: -2100 },
      },
      { slug: "fixture_two", pmcid: "PMC100002" },
    ],
    excluded_controls: [
      { slug: "fixture_control", audit_verdict: "excluded_synthetic_engineering_test_system" },
    ],
  }));
  const cacheKey = (key: string) => createHash("sha256").update(key).digest("hex").slice(0, 24);
  const methods = cacheKey("https://www.ebi.ac.uk/europepmc/webservices/rest/PMC100001/fullTextXML|application/xml");
  const crossref = cacheKey("https://api.crossref.org/works/10.0000%2Ffixture-one|application/json");
  writeFileSync(join(cache, methods + ".xml"),
    "<sec><title>Methods</title><p>We generated a synthetic series of observations using a fixed seed and recorded each value in a spreadsheet.</p></sec>");
  writeFileSync(join(cache, crossref + ".json"), JSON.stringify({
    message: { "is-referenced-by-count": 7 },
  }));
}

interface JsonRpcResponse {
  readonly jsonrpc: string;
  readonly id: string | number | null;
  readonly result?: {
    readonly isError?: boolean;
    readonly content?: ReadonlyArray<{ readonly type: string; readonly text: string }>;
    readonly tools?: ReadonlyArray<{ readonly name: string }>;
    readonly protocolVersion?: string;
    readonly serverInfo?: { readonly name: string };
  };
  readonly error?: { readonly code: number; readonly message: string };
}

async function rpcCall(
  baseUrl: string,
  method: string,
  params?: Record<string, unknown>,
  token: string | null = TEST_TOKEN,
  id: number | string = 1,
): Promise<{ status: number; headers: Headers; json: JsonRpcResponse | null }> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
  };
  if (token !== null) {
    headers.Authorization = `Bearer ${token}`;
  }
  const res = await fetch(`${baseUrl}/mcp`, {
    method: "POST",
    headers,
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
  });
  const text = await res.text();
  return {
    status: res.status,
    headers: res.headers,
    json: text ? (JSON.parse(text) as JsonRpcResponse) : null,
  };
}

async function callTool(
  baseUrl: string,
  name: string,
  args: Record<string, unknown> = {},
): Promise<{ isError: boolean; text: string; parsed: unknown }> {
  const { status, json } = await rpcCall(baseUrl, "tools/call", { name, arguments: args });
  expect(status).toBe(200);
  const text = json?.result?.content?.[0]?.text ?? "";
  const isError = Boolean(json?.result?.isError);
  let parsed: unknown = null;
  if (!isError && text) {
    parsed = JSON.parse(text);
  }
  return { isError, text, parsed };
}

describe("colab-research-broker Streamable HTTP MCP Server", () => {
  let tmpDir: string;
  let running: RunningBrokerServer;
  let mockPidAlive = true;
  let spawnedArgs: ReadonlyArray<string> = [];

  beforeAll(async () => {
    tmpDir = mkdtempSync(join(tmpdir(), "colab-broker-test-"));
    writeForensicsFixture(tmpDir);
    const config: BrokerConfigData = {
      host: "127.0.0.1",
      port: 0, // ephemeral OS-assigned port
      prngForensicsDir: tmpDir,
      colabBin: join(tmpDir, "colab"),
      pythonBin: detectPythonBinary(),
      statePath: join(tmpDir, "state.json"),
      tokenPath: join(tmpDir, "token"),
      authToken: TEST_TOKEN,
      globalCuCap: 20.0, // low cap to test CU circuit breaker cleanly
      perJobMaxCu: 100.0,
      tmpLogDir: tmpDir,
      verifyScriptPath: join(process.cwd(), "python", "verify_recipe.py"),
      verifyTimeoutMs: 15_000,
    };

    const configLayer = Layer.succeed(BrokerConfig, config);
    const ledgerLayer = Layer.effect(
      BrokerLedger,
      makeBrokerLedger(config, () => mockPidAlive),
    );
    const fakeColab: ColabCliService = {
      getUsage: () =>
        Effect.succeed({
          live_balance_cu: 2389.9,
          usage_rate_cu_per_hr: 0.0,
          active_assignments: 0,
        }),
      getSessions: () =>
        Effect.succeed({
          active_sessions: [
            // Inject synthetic token to verify recursive output redaction!
            `session-demo?colab-runtime-proxy-token=LEAKED_PROXY_ABC123&broker=${TEST_TOKEN}`,
          ],
        }),
    };
    const colabLayer = Layer.succeed(ColabCli, fakeColab);

    const fakeSpawner: ProcessSpawner = {
      spawnDetached: ({ args, logPath }) =>
        Effect.sync(() => {
          spawnedArgs = args;
          writeFileSync(
            logPath,
            "[colab_campaign 10:00:01] allocated Colab GPU session\n" +
              "[colab_campaign 10:01:00] poll elapsed=60s alive=True phase=scan:pmc_recent sources_done=0 hits=2 log_bytes=2048 gpu=88% mem=4000/15360MiB idle=0s\n" +
              "[colab_campaign 10:02:00] CU check: spent~=0.42 / stage_cap=5.00 (rate=2.73/hr) colab-runtime-proxy-token=SECRET_SHOULD_REDACT\n",
            "utf8",
          );
          return process.pid;
        }),
    };
    const runnerLayer = Layer.effect(
      ScanRunner,
      Effect.map(BrokerLedger, (ledger) => makeScanRunner(config, ledger, fakeSpawner)),
    ).pipe(Layer.provide(ledgerLayer));

    const dossierLayer = DossierReaderLive.pipe(
      Layer.provide(Layer.merge(configLayer, ledgerLayer)),
    );
    const verifierLayer = RecipeVerifierLive.pipe(Layer.provide(configLayer));

    const servicesLayer: Layer.Layer<BrokerServices, unknown, never> = Layer.mergeAll(
      configLayer,
      ledgerLayer,
      colabLayer,
      runnerLayer,
      dossierLayer,
      verifierLayer,
    );

    running = await startTestBroker(servicesLayer);
  });

  afterAll(async () => {
    await running?.close();
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it("serves unauthenticated /health with zero sensitive info", async () => {
    const res = await fetch(`${running.url}/health`);
    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body).toEqual({ ok: true });
  });

  it("enforces strict Bearer auth (401 on missing or invalid tokens across POST/GET/DELETE /mcp)", async () => {
    const rNoAuth = await rpcCall(running.url, "ping", {}, null);
    expect(rNoAuth.status).toBe(401);
    expect(rNoAuth.headers.get("www-authenticate")).toContain("Bearer");

    const rBadShort = await rpcCall(running.url, "ping", {}, "wrong");
    expect(rBadShort.status).toBe(401);

    const rBadSameLen = await rpcCall(
      running.url,
      "ping",
      {},
      "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    );
    expect(rBadSameLen.status).toBe(401);

    const rGetNoAuth = await fetch(`${running.url}/mcp`);
    expect(rGetNoAuth.status).toBe(401);

    const rDelNoAuth = await fetch(`${running.url}/mcp`, { method: "DELETE" });
    expect(rDelNoAuth.status).toBe(401);
  });

  it("completes Streamable HTTP MCP handshake (initialize, notifications/initialized, ping, tools/list, GET, DELETE)", async () => {
    const initRes = await rpcCall(running.url, "initialize", {
      protocolVersion: "2025-03-26",
      clientInfo: { name: "vitest-client", version: "1.0.0" },
    });
    expect(initRes.status).toBe(200);
    expect(initRes.headers.get("mcp-session-id")).toBeTruthy();
    expect(initRes.json?.result?.protocolVersion).toBe("2025-03-26");
    expect(initRes.json?.result?.serverInfo?.name).toBe("colab-research-broker");

    const init2024 = await rpcCall(running.url, "initialize", {
      protocolVersion: "2024-11-05",
    });
    expect(init2024.json?.result?.protocolVersion).toBe("2024-11-05");

    const notifRes = await rpcCall(running.url, "notifications/initialized", {});
    expect(notifRes.status).toBe(202);

    const pingRes = await rpcCall(running.url, "ping", {});
    expect(pingRes.status).toBe(200);
    expect(pingRes.json?.result).toEqual({});

    const listRes = await rpcCall(running.url, "tools/list", {});
    expect(listRes.status).toBe(200);
    const names = (listRes.json?.result?.tools ?? []).map((t) => t.name);
    expect(names).toEqual([
      "lab_budget_status",
      "lab_submit_scan",
      "lab_job_status",
      "lab_get_dossier",
      "lab_verify_recipe",
    ]);

    const getJson = await fetch(`${running.url}/mcp`, {
      headers: { Authorization: `Bearer ${TEST_TOKEN}`, Accept: "application/json" },
    });
    expect(getJson.status).toBe(200);

    const getSse = await fetch(`${running.url}/mcp`, {
      headers: { Authorization: `Bearer ${TEST_TOKEN}`, Accept: "text/event-stream" },
    });
    expect(getSse.status).toBe(405);

    const delRes = await fetch(`${running.url}/mcp`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${TEST_TOKEN}` },
    });
    expect(delRes.status).toBe(204);
  });

  it("returns merged budget status and automatically redacts tokens in lab_budget_status", async () => {
    const res = await callTool(running.url, "lab_budget_status", {});
    expect(res.isError).toBe(false);
    expect(res.text).not.toContain("LEAKED_PROXY_ABC123");
    expect(res.text).not.toContain(TEST_TOKEN);

    const data = res.parsed as Record<string, unknown>;
    expect(data.live_balance_cu).toBe(2389.9);
    expect(data.broker_spent_cu).toBe(0);
    expect(data.broker_cap_cu).toBe(20);
    expect(data.remaining_budget_cu).toBe(20);
    expect(data.prior_campaign_spent_cu).toBe(11.35);
    expect(data.active_job).toBeNull();
  });

  it("enforces strict schema validation, dry_run, CU circuit breaker, concurrency=1 lock, and <1KB job status", async () => {
    // 1. Invalid stage_name (path traversal / shell chars)
    const badStage = await callTool(running.url, "lab_submit_scan", {
      stage_name: "../evil;rm",
      sources: ["pmc_recent"],
      limit_per_source: 10,
      engine_set: "core",
      seed_tier: "tier_smoke",
      max_cu: 2.0,
      dry_run: true,
    });
    expect(badStage.isError).toBe(true);
    expect(badStage.text).toContain("ValidationError");

    // 2. Excess unknown property rejected
    const badExtra = await callTool(running.url, "lab_submit_scan", {
      stage_name: "safe_stage",
      sources: ["pmc_recent"],
      limit_per_source: 10,
      engine_set: "core",
      seed_tier: "tier_smoke",
      max_cu: 2.0,
      dry_run: true,
      raw_shell: "whoami",
    });
    expect(badExtra.isError).toBe(true);

    // 3. Per-job hard cap (> 100.0 CU) rejected by schema
    const overPerJob = await callTool(running.url, "lab_submit_scan", {
      stage_name: "safe_stage",
      sources: ["pmc_recent"],
      limit_per_source: 10,
      engine_set: "core",
      seed_tier: "tier_smoke",
      max_cu: 120.0,
      dry_run: true,
    });
    expect(overPerJob.isError).toBe(true);

    // 4. Global remaining CU circuit breaker (22.0 > 20.0 cap)
    const overGlobal = await callTool(running.url, "lab_submit_scan", {
      stage_name: "safe_stage",
      sources: ["pmc_recent"],
      limit_per_source: 10,
      engine_set: "core",
      seed_tier: "tier_smoke",
      max_cu: 22.0,
      dry_run: true,
    });
    expect(overGlobal.isError).toBe(true);
    expect(overGlobal.text).toContain("BudgetExceededError");

    // 5. Valid dry_run succeeds and does NOT block concurrency
    const dryRes = await callTool(running.url, "lab_submit_scan", {
      stage_name: "dry_probe_1",
      sources: ["pmc_recent", "zenodo"],
      pmc_range: { start_pmcid: 13800000, end_pmcid: 13869999 },
      limit_per_source: 50,
      engine_set: "core",
      seed_tier: "tier_smoke",
      max_cu: 3.5,
      dry_run: true,
    });
    expect(dryRes.isError).toBe(false);
    const dryData = dryRes.parsed as Record<string, unknown>;
    expect(dryData.status).toBe("dry_run");
    expect(dryData.dry_run).toBe(true);

    const dryStatus = await callTool(running.url, "lab_job_status", {
      job_id: dryData.job_id as string,
    });
    expect(dryStatus.isError).toBe(false);
    expect(Buffer.byteLength(dryStatus.text, "utf8")).toBeLessThan(1024);
    expect((dryStatus.parsed as Record<string, unknown>).status).toBe("dry_run");

    // 6. Live scan launches, reserves CU, and locks concurrency=1
    mockPidAlive = true;
    const live1 = await callTool(running.url, "lab_submit_scan", {
      stage_name: "live_stage_alpha",
      sources: ["pmc_tail"],
      limit_per_source: 25,
      engine_set: "extended",
      seed_tier: "tier_common",
      max_cu: 5.0,
      dry_run: false,
    });
    expect(live1.isError).toBe(false);
    const live1Data = live1.parsed as Record<string, unknown>;
    expect(live1Data.status).toBe("running");
    expect(spawnedArgs).toContain("--stage");
    expect(spawnedArgs).toContain("live_stage_alpha");

    // Concurrent second live scan MUST be rejected with ConcurrencyLimitError!
    const live2 = await callTool(running.url, "lab_submit_scan", {
      stage_name: "live_stage_beta",
      sources: ["figshare"],
      limit_per_source: 25,
      engine_set: "core",
      seed_tier: "tier_smoke",
      max_cu: 2.0,
      dry_run: false,
    });
    expect(live2.isError).toBe(true);
    expect(live2.text).toContain("ConcurrencyLimitError");

    // Check compact job status (< 1 KB) & redaction of log secrets
    const st1 = await callTool(running.url, "lab_job_status", {
      job_id: live1Data.job_id as string,
    });
    expect(st1.isError).toBe(false);
    expect(Buffer.byteLength(st1.text, "utf8")).toBeLessThan(1024);
    expect(st1.text).not.toContain("SECRET_SHOULD_REDACT");
    const st1Obj = st1.parsed as Record<string, unknown>;
    expect(st1Obj.status).toBe("running");
    expect(st1Obj.hits_found).toBe(2);
    expect(st1Obj.cu_spent_est).toBe(0.42);
    expect(st1Obj.stage_progress).toBe("scan:pmc_recent");

    // Oversized multi-MB log test: append 200 KB of noise + token to verify < 1 KB tail bound
    const hugePad = "X".repeat(200_000);
    writeFileSync(
      live1Data.log_summary_path as string,
      `${hugePad}\n[colab_campaign 10:05:00] poll elapsed=300s alive=True phase=scan:pmc_tail hits=7 token=SUPER_SECRET_TOKEN_999\n`,
      "utf8",
    );
    const stHuge = await callTool(running.url, "lab_job_status", {
      job_id: live1Data.job_id as string,
    });
    expect(stHuge.isError).toBe(false);
    expect(Buffer.byteLength(stHuge.text, "utf8")).toBeLessThan(1024);
    expect(stHuge.text).not.toContain("SUPER_SECRET_TOKEN_999");
    expect((stHuge.parsed as Record<string, unknown>).hits_found).toBe(7);

    // Release active job lock by marking mock PID dead
    mockPidAlive = false;
  });

  it("reads dossiers by DOI and slug, merges cached metadata and rejects path traversal", async () => {
    // Verified finding 1 by DOI
    const d1 = await callTool(running.url, "lab_get_dossier", {
      doi_or_slug: "10.0000/fixture-one",
    });
    expect(d1.isError).toBe(false);
    const obj1 = d1.parsed as {
      metadata: Record<string, unknown>;
      matched_series_sample: Array<Record<string, unknown>>;
      residual_stats: Record<string, unknown>;
      methods_excerpt: string;
      crossref_status: Record<string, unknown>;
      disclosure_flags: Record<string, unknown>;
    };
    expect(obj1.metadata.slug).toBe("10_0000_fixture_one");
    expect(obj1.metadata.pmcid).toBe("PMC100001");
    expect(obj1.metadata.audit_verdict).toBe("verified_net_new_undisclosed");
    expect(obj1.matched_series_sample.length).toBeGreaterThan(0);
    expect(Number(obj1.residual_stats.min_log10_p_adj)).toBeLessThan(-2000);
    expect(obj1.methods_excerpt).toContain("synthetic series of observations");
    expect(obj1.crossref_status.checked).toBe(true);
    expect(obj1.crossref_status.citation_count).toBe(7);
    expect(obj1.disclosure_flags.blacklight_overlap).toBe(false);

    // Verified finding 2 by slug
    const d2 = await callTool(running.url, "lab_get_dossier", {
      doi_or_slug: "fixture_two",
    });
    expect(d2.isError).toBe(false);
    expect((d2.parsed as { metadata: { pmcid: string } }).metadata.pmcid).toBe("PMC100002");

    // Excluded control by slug
    const dExcl = await callTool(running.url, "lab_get_dossier", {
      doi_or_slug: "fixture_control",
    });
    expect(dExcl.isError).toBe(false);
    expect(
      (dExcl.parsed as { metadata: { audit_verdict: string } }).metadata.audit_verdict,
    ).toBe("excluded_synthetic_engineering_test_system");

    // Path traversal attacks MUST fail with SecurityViolationError
    for (const attack of [
      "../../etc/passwd",
      "../audit/verified_findings.json",
      "/etc/passwd",
      "file:///etc/passwd",
      "foo\\..\\bar",
      "~/.config/colab-research-broker/token",
    ]) {
      const bad = await callTool(running.url, "lab_get_dossier", { doi_or_slug: attack });
      expect(bad.isError).toBe(true);
      expect(bad.text).toContain("SecurityViolationError");
    }
  });

  it("blocks malicious AST payloads and disallowed hosts in lab_verify_recipe", async () => {
    const baseValid = {
      source_url_allowlisted:
        "https://pmc-oa-opendata.s3.amazonaws.com/PMC13788032.1/42003_2026_10749_MOESM3_ESM.xlsx",
      sheet: "s7d",
      col_or_row_spec: "Integrated_Optical_Density_of_CRMP4",
      prng_engine: "numpy_mt19937_randn",
      seed: 42,
      offset: 220,
    };

    const evilExpressions = [
      "__import__('os').system('id')",
      "os.system('ls')",
      "eval('1+1')",
      "exec('import os')",
      "open('/etc/passwd').read()",
      "(1).__class__.__base__.__subclasses__()",
      "getattr(z, '__class__')",
      "z.tofile('/tmp/pwn.bin')",
      "(lambda x: x)(z)",
      "[x for x in z]",
      "z + 1; import os",
    ];

    for (const expr of evilExpressions) {
      const res = await callTool(running.url, "lab_verify_recipe", {
        ...baseValid,
        transform_expr: expr,
      });
      expect(res.isError).toBe(true);
      expect(res.text).toContain("SecurityViolationError");
    }

    const evilUrls = [
      "https://evil.example.com/data.csv",
      "http://pmc-oa-opendata.s3.amazonaws.com/PMC13788032.1/test.xlsx",
      "http://127.0.0.1:4789/health",
      "https://169.254.169.254/latest/meta-data/",
      "https://user:pass@zenodo.org/api/records/1/files/a.csv/content",
      "https://pmc-oa-opendata.s3.amazonaws.com.evil.org/a.xlsx",
    ];

    for (const url of evilUrls) {
      const res = await callTool(running.url, "lab_verify_recipe", {
        ...baseValid,
        source_url_allowlisted: url,
        transform_expr: "10.0 * z + 50.0",
      });
      expect(res.isError).toBe(true);
      expect(res.text).toContain("SecurityViolationError");
    }
  });
});
