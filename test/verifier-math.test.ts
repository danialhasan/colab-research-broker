import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Effect } from "effect";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { type BrokerConfigData, detectPythonBinary } from "../src/config.js";
import { makeRecipeVerifier } from "../src/verifier.js";

const PYTHON_BIN = detectPythonBinary();
const VERIFY_SCRIPT = join(process.cwd(), "python", "verify_recipe.py");

describe("lab_verify_recipe sandboxed Python math & Layer-2 AST isolation", () => {
  let tmpDir: string;
  let xlsxFixture: string;
  let csvFixture: string;
  let verifierConfig: BrokerConfigData;

  beforeAll(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "colab-broker-math-"));
    xlsxFixture = join(tmpDir, "synthetic_paper.xlsx");
    csvFixture = join(tmpDir, "synthetic_paper.csv");

    // Keep Python imports and bytecode inside the temporary checkout.
    const src = join(tmpDir, "src");
    mkdirSync(src);
    writeFileSync(join(src, "__init__.py"), "");
    copyFileSync(join(import.meta.dirname, "fixtures", "generators.py"), join(src, "generators.py"));
    const genScript = `
import csv, sys
import numpy as np
import openpyxl
sys.path.insert(0, ${JSON.stringify(tmpDir)})
from src.generators import generate_stream

z42 = np.random.RandomState(42).standard_normal(440)
col_clip = np.clip(10.0 * z42[220:440] + 50.0, 20.0, 80.0)
col_round = np.round(np.clip(12.0 * z42[0:220] + 50.0, 20.0, 80.0), 2)

wb = openpyxl.Workbook()
ws = wb.active
ws.title = "s7d"
ws.append(["SampleID", "HIF1a_Rounded", "CRMP4_Clipped"])
for idx in range(220):
    ws.append([f"S{idx+1}", float(col_round[idx]), float(col_clip[idx])])
wb.save(${JSON.stringify(xlsxFixture)})

zr = generate_stream("r_mt19937_runif", 42, 100)
# Reference values for set.seed(42) followed by runif(3).
np.testing.assert_allclose(zr[:3], [0.9148060434963554, 0.9370754132978618, 0.2861395347863436], rtol=0, atol=1e-15)
y_r = 5.0 * zr[10:75] + 1.5
with open(${JSON.stringify(csvFixture)}, "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f)
    w.writerow(["idx", "magnitude"])
    for idx, val in enumerate(y_r):
        w.writerow([idx, repr(float(val))])
`;
    execFileSync(PYTHON_BIN, ["-I", "-c", genScript], { stdio: "pipe" });

    verifierConfig = {
      host: "127.0.0.1",
      port: 0,
      prngForensicsDir: tmpDir,
      colabBin: join(tmpDir, "colab"),
      pythonBin: PYTHON_BIN,
      statePath: join(tmpDir, "state.json"),
      tokenPath: join(tmpDir, "token"),
      authToken: "abcdef0123456789abcdef0123456789",
      globalCuCap: 1588.65,
      perJobMaxCu: 100.0,
      tmpLogDir: tmpDir,
      verifyScriptPath: VERIFY_SCRIPT,
      verifyTimeoutMs: 20_000,
    };
  });

  afterAll(() => {
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it("verifies clipped & rounded NumPy MT19937 series in .xlsx to EXACT_MATCH and fails negative-control seed+1", async () => {
    const verifier = makeRecipeVerifier(verifierConfig);

    // Exact match on clipped column by header
    const resClip = await Effect.runPromise(
      verifier.verifyRecipe(
        {
          source_url_allowlisted:
            "https://pmc-oa-opendata.s3.amazonaws.com/PMC13788032.1/synthetic_paper.xlsx",
          sheet: "s7d",
          col_or_row_spec: "CRMP4_Clipped",
          prng_engine: "numpy_mt19937_randn",
          seed: 42,
          offset: 220,
          transform_expr: "np.clip(10.0 * z + 50.0, 20.0, 80.0)",
        },
        { localFixturePath: xlsxFixture },
      ),
    );
    expect(resClip.verdict).toBe("EXACT_MATCH");
    expect(resClip.matched_cells).toBe(220);
    expect(resClip.total_cells).toBe(220);
    expect(resClip.max_abs_err).toBeLessThan(1e-12);
    expect(resClip.pearson_r).toBeGreaterThan(0.999999);

    // Exact match on rounded+clipped column via Excel A1 range (B2:B221)
    const resRange = await Effect.runPromise(
      verifier.verifyRecipe(
        {
          source_url_allowlisted:
            "https://pmc-oa-opendata.s3.amazonaws.com/PMC13788032.1/synthetic_paper.xlsx",
          sheet: "s7d",
          col_or_row_spec: "B2:B221",
          prng_engine: "numpy_mt19937_randn",
          seed: 42,
          offset: 0,
          transform_expr: "round(clip(12.0 * z + 50.0, 20.0, 80.0), 2)",
        },
        { localFixturePath: xlsxFixture },
      ),
    );
    expect(resRange.verdict).toBe("EXACT_MATCH");
    expect(resRange.matched_cells).toBe(220);
    expect(resRange.max_abs_err).toBeLessThan(1e-12);

    // Negative control: wrong seed (seed=43) MUST collapse to NO_MATCH
    const resNeg = await Effect.runPromise(
      verifier.verifyRecipe(
        {
          source_url_allowlisted:
            "https://pmc-oa-opendata.s3.amazonaws.com/PMC13788032.1/synthetic_paper.xlsx",
          sheet: "s7d",
          col_or_row_spec: "CRMP4_Clipped",
          prng_engine: "numpy_mt19937_randn",
          seed: 43,
          offset: 220,
          transform_expr: "np.clip(10.0 * z + 50.0, 20.0, 80.0)",
        },
        { localFixturePath: xlsxFixture },
      ),
    );
    expect(resNeg.verdict).toBe("NO_MATCH");
    expect(resNeg.matched_cells).toBeLessThan(50);
  });

  it("verifies R Mersenne-Twister runif CSV fixture with column slice syntax", async () => {
    const verifier = makeRecipeVerifier(verifierConfig);
    const resCsv = await Effect.runPromise(
      verifier.verifyRecipe(
        {
          source_url_allowlisted: "https://zenodo.org/api/records/1/files/synthetic_paper.csv/content",
          col_or_row_spec: "col:magnitude[5:55]",
          prng_engine: "r_mt19937_runif",
          seed: 42,
          offset: 15,
          transform_expr: "5.0 * z + 1.5",
        },
        { localFixturePath: csvFixture },
      ),
    );
    expect(resCsv.verdict).toBe("EXACT_MATCH");
    expect(resCsv.matched_cells).toBe(50);
    expect(resCsv.total_cells).toBe(50);
    expect(resCsv.max_abs_err).toBeLessThan(1e-12);
  });

  it("independently blocks AST breakout and DoS expressions in Layer-2 Python evaluator", () => {
    const runRawPython = (expr: string): { ok: boolean; error_type?: string; message?: string } => {
      const input = JSON.stringify({
        prng_forensics_dir: tmpDir,
        source_url_allowlisted: "https://zenodo.org/api/records/1/files/synthetic_paper.csv/content",
        local_fixture_path: csvFixture,
        sheet: "",
        col_or_row_spec: "magnitude",
        prng_engine: "r_mt19937_runif",
        seed: 42,
        offset: 10,
        transform_expr: expr,
      });
      try {
        const out = execFileSync(PYTHON_BIN, ["-I", "-u", VERIFY_SCRIPT], {
          input,
          encoding: "utf8",
          env: { PATH: process.env.PATH ?? "", BROKER_ALLOW_TEST_FIXTURE: "1" },
        });
        return JSON.parse(out.trim()) as { ok: boolean; error_type?: string; message?: string };
      } catch (err: unknown) {
        const stdout = (err as { stdout?: string })?.stdout ?? "";
        return JSON.parse(stdout.trim()) as { ok: boolean; error_type?: string; message?: string };
      }
    };

    for (const attack of [
      "z.tofile('/tmp/escape')",
      "np.load('/etc/passwd')",
      "z ** 99999",
      "().__class__",
      "__import__('os').popen('id').read()",
      "open('/etc/passwd')",
      "round(z, 999)",
    ]) {
      const out = runRawPython(attack);
      expect(out.ok).toBe(false);
      expect(out.error_type).toBe("security");
    }
  });
});
