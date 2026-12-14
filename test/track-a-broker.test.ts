import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Effect } from "effect";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { ColabCli, makeColabCli } from "../src/colab.js";
import { BrokerConfig, type BrokerConfigData, detectPythonBinary } from "../src/config.js";
import { DossierReader, makeDossierReader } from "../src/dossier.js";
import { BrokerLedger, makeBrokerLedger, type BrokerLedgerService } from "../src/ledger.js";
import { handleMcpHttpRequest } from "../src/mcp.js";
import { makeScanRunner, type ProcessSpawner, ScanRunner } from "../src/runner.js";
import { DEFAULT_GLOBAL_REMAINING_CAP_CU, PER_JOB_MAX_CU, VECTOR_SOURCES } from "../src/schema.js";
import { makeRecipeVerifier, RecipeVerifier } from "../src/verifier.js";

const base = {
  stage_name: "test_stage", engine_set: "core", seed_tier: "tier_common", max_cu: 24, dry_run: true,
};
const sheet = { ...base, sources: ["pmc_recent"], limit_per_source: 1 };
const vector = { ...base, mode: "pdf_vector_v1" };
const features = '{"geometry_kind":"scatter","values":[1,2,3]}\n';
const registered = {
  ...vector, manifest_id: "frozen_01", manifest_sha256: createHash("sha256").update(features).digest("hex"),
  protocol_sha256: "a".repeat(64),
};

describe("Track A MCP submissions and dossiers", () => {
  let root: string;
  let manifest: string;
  let config: BrokerConfigData;
  let ledger: BrokerLedgerService;
  type Launch = Parameters<ProcessSpawner["spawnDetached"]>[0];
  let launches: Launch[];
  let inspect: (launch: Launch) => void;

  beforeEach(async () => {
    root = mkdtempSync(join(tmpdir(), "broker-track-a-"));
    mkdirSync(join(root, "manifests"));
    manifest = join(root, "manifests", "frozen_01.jsonl");
    writeFileSync(manifest, features);
    config = {
      host: "127.0.0.1", port: 0, prngForensicsDir: root, tmpLogDir: root,
      statePath: join(root, "state.json"), pythonBin: detectPythonBinary(), colabBin: "/unused",
      authToken: "synthetic-secret-in-test", tokenPath: "/unused", verifyScriptPath: "/unused",
      verifyTimeoutMs: 1, globalCuCap: DEFAULT_GLOBAL_REMAINING_CAP_CU, perJobMaxCu: PER_JOB_MAX_CU,
    };
    ledger = await Effect.runPromise(makeBrokerLedger(config, () => true));
    launches = [];
    inspect = () => {};
  });
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  async function call(args: Record<string, unknown>, name = "lab_submit_scan") {
    const runner = makeScanRunner(config, ledger, {
      spawnDetached: params => Effect.sync(() => {
        launches.push(params);
        inspect(params);
        return process.pid;
      }),
    });
    const response = await Effect.runPromise(handleMcpHttpRequest({
      method: "POST",
      rawBody: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
    }).pipe(
      Effect.provideService(BrokerConfig, config),
      Effect.provideService(BrokerLedger, ledger),
      Effect.provideService(ScanRunner, runner),
      Effect.provideService(DossierReader, makeDossierReader(config, ledger)),
      Effect.provideService(ColabCli, makeColabCli(config)),
      Effect.provideService(RecipeVerifier, makeRecipeVerifier(config)),
    ));
    const { result } = JSON.parse(response.body!);
    const text = result.content[0].text;
    return result.isError ? { error: text } : JSON.parse(text);
  }

  it("resolves legacy defaults without launching or reserving CU", async () => {
    expect(await call(sheet)).toMatchObject({
      ...sheet, mode: "spreadsheet_v1", entrypoint: "colab_campaign.py", scanner: "scanner_gpu.py",
      deep_offset: false, stream_length: 4096, status: "dry_run", remaining_budget_cu: 1588.65,
      concurrency_guard: { max_concurrent_jobs: 1, available: true, active_job_id: null },
    });
    expect((await call({ ...sheet, stream_length: 4097 })).stream_length).toBe(8192);
    expect(launches).toHaveLength(0);
  });

  it("rejects cross-mode inputs, incomplete or ambiguous selections and arbitrary options", async () => {
    for (const bad of [
      { ...sheet, sources: ["arxiv_vector"] }, { ...sheet, mode: "pdf_vector_v1" },
      { ...sheet, sources: ["pmc_recent", "elife_vector"] }, { ...sheet, sources: ["https://example.org"] },
      { ...sheet, protocol_sha256: "b".repeat(64) }, { ...sheet, manifest_id: "abc" },
      { ...sheet, raw_shell: "--extra" }, { ...sheet, sources: ["pmc_recent;echo"] },
      { ...sheet, limit_per_source: undefined }, vector,
      { ...registered, manifest_id: undefined }, { ...registered, manifest_sha256: undefined },
      { ...registered, sources: ["arxiv_vector"], limit_per_source: 1 },
      { ...registered, protocol_sha256: "Z".repeat(64) }, { ...registered, manifest_id: "../frozen_01" },
      { ...registered, manifest_id: "https://example.org" }, { ...registered, manifest_id: "missing" },
      { ...registered, manifest_sha256: "b".repeat(64) },
    ]) {
      expect((await call(bad)).error).toContain("ValidationError");
    }
    expect(launches).toHaveLength(0);
  });

  it("verifies exact bytes for each submission and rejects linked files and directories", async () => {
    const dry = await call(registered);
    expect(dry).toMatchObject({
      ...registered, entrypoint: "vector_campaign.py", scanner: "deep_offset_gpu.py", status: "dry_run",
    });
    expect(dry).not.toHaveProperty("sources");
    writeFileSync(manifest, features + "\n");
    expect((await call({ ...registered, dry_run: false })).error).toContain("ValidationError");
    writeFileSync(manifest, features);
    symlinkSync(manifest, join(root, "manifests", "linked.jsonl"));
    expect((await call({ ...registered, manifest_id: "linked" })).error).toContain("ValidationError");
    renameSync(join(root, "manifests"), join(root, "elsewhere"));
    symlinkSync(join(root, "elsewhere"), join(root, "manifests"));
    expect((await call(registered)).error).toContain("ValidationError");
    expect(launches).toHaveLength(0);
  });

  it("bounds stream lengths and uses separate CLI arguments for deep offset", async () => {
    const deep = { ...sheet, deep_offset: true };
    for (const stream_length of [4095, 4096.5, 2097153, "8192"]) {
      expect((await call({ ...deep, stream_length })).error).toContain("ValidationError");
    }
    expect((await call(deep)).stream_length).toBe(2097152);
    expect((await call({ ...deep, stream_length: 4096 })).stream_length).toBe(4096);
    const job = await call({ ...deep, stream_length: 2097152, dry_run: false });
    expect(job.status).toBe("running");
    const { args, env } = launches[0]!;
    expect(args.slice(-3)).toEqual(["--deep-offset", "--stream-length", "2097152"]);
    expect(env).not.toHaveProperty("BROKER_AUTH_TOKEN");
    expect(await call(registered)).toMatchObject({
      remaining_budget_cu: 1564.65,
      concurrency_guard: { available: false, active_job_id: job.job_id },
    });
    expect((await call({ ...registered, dry_run: false })).error).toContain("ConcurrencyLimitError");
    expect(launches).toHaveLength(1);
  });

  it("routes all explicit vector sources to the adapter without a manifest", async () => {
    const request = { ...vector, sources: VECTOR_SOURCES, limit_per_source: 3 };
    expect(await call(request)).toMatchObject({ ...request, deep_offset: true, stream_length: 2097152 });
    expect((await call({ ...request, dry_run: false })).status).toBe("running");
    const { args, manifestFd } = launches[0]!;
    expect(args[1]).toMatch(/\/vector_campaign\.py$/);
    expect(args[args.indexOf("--sources") + 1]).toBe(VECTOR_SOURCES.join(","));
    expect(manifestFd).toBeUndefined();
  });

  it("passes a pinned descriptor to the Python adapter with an offline campaign stub", async () => {
    const src = join(root, "src");
    mkdirSync(src);
    for (const name of ["generators", "harvester", "scanner_gpu", "deep_offset_gpu", "pdf_vector_extractor", "vector_pdf_harvester"]) {
      writeFileSync(join(src, name + ".py"), "");
    }
    writeFileSync(join(root, "blindspots.json"), "{}");
    writeFileSync(join(src, "colab_campaign.py"), `
from pathlib import Path
import tarfile, tempfile
PROJECT_ROOT = Path.cwd()
SRC_DIR = PROJECT_ROOT / "src"
REMOTE_PIPELINE_TEMPLATE = ""
def run_campaign(**args):
    assert args["deep_offset"] and args["cu_cap"] == 24 and args["sources"] == "registered_manifest"
    path = build_bundle(Path(tempfile.gettempdir()) / "test.tgz")
    with tarfile.open(path) as bundle:
        assert "remote_pipeline.py" in bundle.getnames()
        (PROJECT_ROOT / "snapshot").write_bytes(bundle.extractfile("features.jsonl").read())
    return {"remote_exec": {"exit_code": 0}}
`);
    inspect = ({ command, args, cwd, env, manifestFd }) => {
      renameSync(manifest, manifest + ".saved");
      writeFileSync(manifest, "replacement");
      execFileSync(command, args, { cwd, env, stdio: ["ignore", "pipe", "pipe", manifestFd!] });
    };
    const job = await call({ ...registered, dry_run: false });
    expect(job.status).toBe("running");
    expect(launches[0]!.args).not.toContain("--sources");
    expect(launches[0]!.args).not.toContain(manifest);
    expect(readFileSync(join(root, "snapshot"), "utf8")).toBe(features);
  });

  it("preserves job PDF geometry despite prior spreadsheet results for the same DOI", async () => {
    const job = await call({ ...registered, dry_run: false });
    const dir = join(root, "results", base.stage_name);
    mkdirSync(dir, { recursive: true });
    const hit = {
      doi: "10.0000/test", source_pdf_page: 2, drawing_id: 0, geometry_kind: "polyline",
      quantization_step_pt: 0.0125, transform: "diff2", log10_p_adj: -32.75,
    };
    writeFileSync(join(root, "results", "triage_candidates.json"), JSON.stringify({
      candidates: [{ slug: "test", doi: hit.doi, hits: [{ sheet: "old" }] }],
    }));
    mkdirSync(join(root, "audit"));
    writeFileSync(join(root, "audit", "verified_findings.json"), JSON.stringify({
      verified_findings: [{ slug: "old", doi: hit.doi, seeds_verified: [55], source_axis: "pmc_recent" }],
    }));
    writeFileSync(join(dir, "raw_hits.jsonl"), JSON.stringify({
      ...hit, missing_indices: Array.from({ length: 2000 }, (_, i) => i), campaign_source: "elife_vector",
      reproducible_snippet: "redact " + config.authToken, engine: "numpy_mt19937_rand",
    }) + "\n");
    const dossier = await call({ job_id: job.job_id }, "lab_get_dossier");
    const { doi, ...sample } = hit;
    expect(dossier.metadata).toMatchObject({ doi, source_axis: "elife_vector" });
    expect(dossier.residual_stats.seeds_verified).toEqual([]);
    expect(dossier.matched_series_sample[0]).toMatchObject({
      ...sample, missing_indices_count: 2000, generator: "numpy_mt19937_rand",
    });
    expect(dossier.matched_series_sample[0]).not.toHaveProperty("missing_indices");
    expect(JSON.stringify(dossier)).not.toContain(config.authToken);
    expect(JSON.stringify(dossier).length).toBeLessThan(3000);
  });

  it("does not attribute a previous campaign's receipts or hits to a dry run", async () => {
    const dir = join(root, "results", base.stage_name);
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "raw_hits.jsonl"), '{"doi":"10.0000/old"}\n');
    writeFileSync(join(dir, "checkpoint_status.json"), '{"total_hits":99}');
    writeFileSync(join(dir, "run_receipt.json"), '{"error":"old error"}');
    const { job_id, stage_available } = await call(registered);
    expect(stage_available).toBe(false);
    expect(await call({ job_id }, "lab_job_status")).toMatchObject({
      mode: vector.mode, hits_found: 0, error_if_any: null,
    });
    expect((await call({ job_id }, "lab_get_dossier")).error).toContain("NotFoundError");
    expect((await call({ ...registered, dry_run: false })).error).toContain("ValidationError");
    expect(launches).toHaveLength(0);
  });
});
