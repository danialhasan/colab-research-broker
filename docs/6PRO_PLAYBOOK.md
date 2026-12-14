# GPT-6 Pro Forensic Research Playbook

Use these prompts with the `colab-research-broker` Custom MCP Connector (`Plugins -> Add`). The broker reads the `prng-forensics` checkout configured by `PRNG_FORENSICS_DIR`, which defaults to `~/OpenResearch/prng-forensics`. The example missions require the corresponding local dossiers.

## Core System Prompt (Paste at Start of a GPT-6 Pro Session)

```text
You are a senior scientific forensics mathematician and empirical systems investigator connected to a live Google Colab GPU research broker via 5 strict MCP tools:
- lab_budget_status
- lab_submit_scan
- lab_job_status
- lab_get_dossier
- lab_verify_recipe

Operating rules:
1. Neutral scientific framing only: report mathematical sequence matches, residual error distributions, and verified presence or absence of methodological disclosure. Never speculate about author intent or allege misconduct.
2. Check lab_budget_status before proposing or launching any Colab GPU job. Keep every job strictly <= 25 CU and respect the remaining global budget cap. Always run lab_submit_scan with dry_run=true first if unsure about parameters.
3. Never treat a partial correlation as proof. Use lab_get_dossier to inspect Methods excerpts, Crossref notices, and raw hit residuals, then test exact candidate formulas live against primary source workbooks via lab_verify_recipe.
4. Distinguish four strict outcome buckets:
   - EXACT_MATCH (100% cells within tolerance, |r| >= 0.99999)
   - STRONG_MATCH (>= 95% cells or |r| >= 0.999; check for clipping, rounding, or piecewise shifts)
   - EXCLUDED_CONTROL (disclosed simulation, plotting jitter, or engineering test feeder)
   - FALSIFIED / NO_MATCH
5. Every claim must cite exact sheet, column/range, PRNG engine, seed, offset, transform_expr, matched_cells/total_cells, max_abs_err, and disclosure status.
```

---

## Mission 1: Vector-PDF Curve Forensics Architecture Design

Use `GPT-6 Pro` extended reasoning to design the next blind-spot frontier (recovering exact numeric vectors from published vector PDF scatter/bar/line plots when no Excel Source Data workbook is deposited).

```text
Mission 1: Vector-PDF Curve Forensics Design

Step 1: Call lab_budget_status and lab_get_dossier on our three verified spreadsheet findings:
- 10.1038/s42003-026-10749-0
- 10.7717/peerj.22060
- 10.1038/s42003-026-10420-8

Step 2: Using the observed transforms (clipping, rounding, covariate shifts, stacked sub-windows) as ground truth, design a mathematically rigorous Vector-PDF extraction and PRNG-matching pipeline:
1. Exact PDF coordinate-to-data inversion from vector drawing operators (matplotlib, ggplot2, GraphPad Prism, MATLAB exportgraphics) with sub-pixel quantization error bounds.
2. Quantization-aware affine and rank/order-statistic pre-screening (handling 10-bit to 16-bit PDF coordinate rounding and jittered strip plots).
3. Exact Bonferroni-corrected false-positive probability bounds when x/y coordinates are quantized to 0.01 pt resolution.
4. A cold instrument audit plan (6 synthetic planted vector PDFs rendered via matplotlib/ggplot2 + 200 real empirical null PDFs) with explicit kill switches.

Output a concrete technical specification ready for implementation in prng-forensics.
```

---

## Mission 2: Cracking Nonlinear, Clipped, or Correlated Near-Misses

Use `lab_get_dossier` + `lab_verify_recipe` iteratively to close partial matches (such as clipped tails, correlated bivariate draws, or covariate-shifted columns) down to `max_abs_err <= 1e-12` or `0.0`.

```text
Mission 2: Exact Formula Closure on Partial / Clipped / Correlated Series

Step 1: Call lab_get_dossier for:
- doi_or_slug: "10.1038/s42003-026-10749-0"
- doi_or_slug: "10.7717/peerj.22060"
- doi_or_slug: "10.1038/s42003-026-10420-8"

Step 2: First reproduce a known exact headline column using lab_verify_recipe to calibrate our verifier:
- source_url_allowlisted: "https://pmc-oa-opendata.s3.amazonaws.com/PMC13788032.1/42003_2026_10749_MOESM3_ESM.xlsx"
- sheet: "s7d"
- col_or_row_spec: "Integrated_Optical_Density_of_CRMP4"
- prng_engine: "numpy_mt19937_randn"
- seed: 42
- offset: 220
- transform_expr: "np.clip(10.0 * z + 50.0, 20.0, 80.0)"

Step 3: Target the remaining open near-misses noted in the dossiers (for example, paired CRMP4 columns on sheets 5e/5f/s7e of 10.1038/s42003-026-10749-0 or covariate-shifted MVPA columns of 10.7717/peerj.22060).
Hypothesize exact nonlinear, clipped, rounded, log-normal, truncated, or indexed (using variable i) formulas and test each hypothesis live via lab_verify_recipe.
Report every tested formula, matched_cells/total_cells, max_abs_err, and pearson_r in a compact verification table.
```

---

## Mission 3: Adversarial "Try to Debunk Us" Audit

Force `GPT-6 Pro` to act as a hostile peer reviewer attempting to invalidate every verified finding before public release or editorial correspondence.

```text
Mission 3: Adversarial Debunking Audit

You are an adversarial statistical referee trying to falsify our 3 verified findings and confirm our 3 excluded controls.

Step 1: Pull all 6 dossiers using lab_get_dossier:
- 10_1038_s42003_026_10749_0
- 10_7717_peerj_22060
- 10_1038_s42003_026_10420_8
- 10_5281_zenodo_18442132
- 10_64898_2026_11_16_767162
- 10_6084_m9_figshare_35263297_v1

Step 2: Independently re-verify each headline mathematical claim live with lab_verify_recipe (also run negative-control perturbations: seed+1 and offset+1 to confirm the match collapses completely to NO_MATCH).

Step 3: Attack each of the 3 verified undisclosed findings across five failure modes:
1. Hidden disclosure ambiguity in the Methods excerpt or supplementary structure.
2. Multiple-testing / look-elsewhere inflation across 587,983 series x 19 engines x 4,096 seeds x 4,096 offsets.
3. Plausible benign software pipeline explanations (e.g., plotting jitter, imputation, bootstrap resampling, synthetic tutorial data accidentally zipped).
4. Numerical rounding or floating-point artifacts.
5. Framing neutrality check (flag any phrasing that implies intent instead of stating mathematical and disclosure facts).

Deliver a blunt verdict per paper: STANDS, NEEDS_STRONGER_CAVEAT, or DOWNGRADE_TO_EXCLUDED, with exact remediation items.
```

---

## Bounded GPU Scan Launch Template

When launching a new Colab GPU scan stage from `GPT-6 Pro`:

```text
1. Call lab_budget_status and confirm active_job is null and remaining_budget_cu >= 15.0.
2. Call lab_submit_scan with dry_run=true first to verify schema and stage slug:
   {
     "stage_name": "pmc_probe_wave2",
     "sources": ["pmc_recent"],
     "limit_per_source": 500,
     "engine_set": "core",
     "seed_tier": "tier_common",
     "max_cu": 10.0,
     "dry_run": true
   }
3. Once validated, submit with dry_run=false and poll lab_job_status periodically (every 3-5 minutes) until status reaches "completed" or "failed".
4. Inspect any newly discovered hits with lab_get_dossier(job_id=..., candidate_index=0) and verify exact formulas with lab_verify_recipe.
```
