# Colab Research Broker (EffectTS MCP Server)

This Model Context Protocol (MCP) server lets ChatGPT run Google Colab scans and verify formulas through a separate `prng-forensics` checkout. The broker uses Node.js 22 and EffectTS to keep Colab credentials and shell access on the host.

From the repository root, install the Node.js dependencies with `pnpm install --frozen-lockfile`. You can [run the tests](#verification--tests) without a Colab account or a separate checkout.

## Security Model

1. **Strict Credential Isolation:** The local Colab CLI manages Google Colab OAuth tokens. The broker never reads or returns Colab OAuth files, never invokes a shell (`execFile` and `spawn` argument arrays only), and strips `BROKER_AUTH_TOKEN` from child process environments.
2. **Constant-Time Bearer Auth:** Every `POST`, `GET`, and `DELETE` call to `/mcp` requires `Authorization: Bearer <token>` verified via SHA-256 + `node:crypto.timingSafeEqual`. The broker accepts its static token or an unexpired OAuth access token. Health, discovery, and dynamic client registration are public.
3. **Automatic Secret Redaction:** Every MCP tool payload, error message, status summary, and persisted ledger write passes through a recursive redaction filter scrubbing OAuth tokens (`ya29.*`, `1//*`), Colab runtime proxy tokens (`colab-runtime-proxy-token`), Bearer headers, private proxy hostnames, API keys, and the broker's own auth token.
4. **Hard Server-Side Compute Unit (CU) Circuit Breaker & Concurrency Lock:**
   - Admits jobs with `0.5 <= max_cu <= 100.0` and passes the requested cap to the campaign.
   - Checks the requested amount against `GLOBAL_CU_CAP` (default `1588.65 CU`) after recorded spending and active reservations. Runtime metering and shutdown depend on the Colab campaign watchdog.
   - Uses an Effect `Semaphore(1)` plus persisted atomic `state.json` (`chmod 600`) to guarantee at most `1` concurrent active Colab GPU job.
5. **Zero-`eval` Sandboxed Math Verifier:** `lab_verify_recipe` enforces an exact HTTPS host allowlist (including across redirects), blocks private/loopback DNS IPs against Server-Side Request Forgery (SSRF), caps downloads at 20 MB, and evaluates numeric NumPy expressions with a pure Abstract Syntax Tree (AST) walker without calling Python `eval()` or `exec()`.

## Allowlisted MCP Tools

| Tool | Purpose | Key Guardrails |
| --- | --- | --- |
| `lab_budget_status` | Live Colab CU balance, active server sessions, broker spend, remaining budget, active job | Read-only `execFile` with isolated `--config`, secret redaction |
| `lab_submit_scan` | Plan or launch a spreadsheet or vector PDF scan | Strict source allowlists, manifest verification, `max_cu <= 100`, global CU cap, concurrency = 1 |
| `lab_job_status` | Compact (`< 1 KB`) job progress, CU estimate, hit count, and last milestone | Reads only last 4 KB of log tail, never dumps multi-MB logs |
| `lab_get_dossier` | High-density Forensic Case Dossier from `results/` and `audit/` | Strict path-traversal guard, merges local EuropePMC Methods + Crossref cache |
| `lab_verify_recipe` | Live sandboxed verification of nonlinear/clipped PRNG formulas against source files | Exact 6-host HTTPS allowlist, SSRF DNS check, pure AST math evaluator |

## Scan plans

Start with `dry_run: true` and supply `stage_name`, `engine_set`, `seed_tier` and `max_cu`. The response includes the resolved entrypoint, scanner, stream length, remaining ledger budget and whether the single GPU slot is available. A dry run records a job without reserving CU or allocating a GPU. It does not run the scientific audits or verify a protocol against a local file.

- `spreadsheet_v1` is the default. Existing requests still use `sources` and `limit_per_source`. The standard scanner defaults to 4,096 draws and rounds up to a power of two. Set `deep_offset: true` to use the deep-offset scanner, which defaults to 2,097,152 draws. Both accept integer `stream_length` values from 4,096 through 2,097,152.
- `pdf_vector_v1` uses the deep-offset scanner for geometry. Supply `limit_per_source` and one or more of `arxiv_vector`, `biorxiv_vector`, `natcomms_vector` and `elife_vector`, or supply only the registered `manifest_id` and `manifest_sha256` for input selection. The broker accepts an optional caller-declared `protocol_sha256` on either PDF route.

An operator registers extracted feature rows in a regular JSONL file at `<state directory>/manifests/<manifest_id>.jsonl`. Use a private directory beside the broker state file and a 3–64 character ID containing only lowercase letters, digits, hyphens and underscores. The broker checks the lowercase SHA-256 digest of the exact bytes on each request. The PDF adapter checks the snapshot before allocation and the transferred file before scanning.

Use a fresh stage name for deep-offset and PDF jobs. To launch, repeat the input with `dry_run: false` after checking `lab_budget_status`. Inspect the returned job with `lab_job_status` and use `job_id` and `candidate_index` with `lab_get_dossier` to read that stage's PDF geometry and `missing_indices_count`. The spreadsheet recipe verifier does not accept PDF inputs.

## Quick Start (3 Steps)

### 1. Generate Bearer Token & Build

Run these commands from the repository root. For live use, set `PRNG_FORENSICS_DIR` to the absolute path of your trusted `prng-forensics` checkout if it differs from the default. Configure the Colab CLI and the Python environment for that checkout before launching scans.

```bash
pnpm install --frozen-lockfile
pnpm build
./scripts/setup-token.sh
```

Keep the static broker token local. The broker still requires it at startup, and ChatGPT obtains separate credentials through OAuth.

### 2. Start Local Broker

```bash
./scripts/start-broker.sh
```

Verify health locally:

```bash
curl -fsS http://127.0.0.1:4789/health
# {"ok":true}
```

### 3. Expose via Cloudflare Tunnel & Connect ChatGPT (`GPT-6 Pro`)

In a second terminal:

```bash
./scripts/start-tunnel.sh
```

Copy the printed `https://<random>.trycloudflare.com` hostname (or use your persistent named tunnel hostname) and configure ChatGPT:

1. Open ChatGPT -> **Settings / Apps & Connectors (Plugins -> Add Custom MCP Connector)**.
2. Set **MCP Server URL** to `https://<your-tunnel-host>/mcp`.
3. Choose **OAuth** and leave the client ID and secret blank for dynamic registration.
4. Run `./scripts/arm-oauth.sh` locally immediately before connecting. Use the same `BROKER_STATE_PATH` setting as the broker.
5. Connect and verify that ChatGPT lists all five tools with both scopes granted.

**Arm only when ready to connect.** The first valid request within three minutes consumes the window. Anyone who can reach the broker can register a client and compete for that window, including clients with loopback callbacks. Restrict tunnel access during pairing. If pairing fails, check the request source before arming again.

Run one broker per state directory and use a trusted proxy that sets the forwarded host and protocol. The broker keeps codes in memory for two minutes and writes client registrations and token digests beside the state ledger. Access tokens last 30 days. Refresh tokens last 90 days and replace both tokens on use. The `research:run` scope permits scan submission, and `research:read` permits the other tools. Both scopes apply when the client requests no scope.

See [docs/6PRO_PLAYBOOK.md](./docs/6PRO_PLAYBOOK.md) for copy-paste system prompts and research mission templates.

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `HOST` | `127.0.0.1` | Bind address (keep loopback when using `cloudflared`) |
| `PORT` | `4789` | Listening TCP port |
| `BROKER_AUTH_TOKEN` | (reads token file) | Optional inline bearer token override |
| `BROKER_TOKEN_PATH` | `~/.config/colab-research-broker/token` | Path to `chmod 600` token file |
| `BROKER_STATE_PATH` | `~/.config/colab-research-broker/state.json` | Atomic JSON state ledger |
| `GLOBAL_CU_CAP` | `1588.65` | Broker-enforced remaining CU ceiling |
| `PRNG_FORENSICS_DIR` | `~/OpenResearch/prng-forensics` | Target forensics repository |
| `COLAB_BIN` | `~/.local/bin/colab` | Path to local Colab CLI binary |
| `PYTHON_BIN` | `python3` on `PATH` with NumPy and openpyxl | Python 3 executable for scans and recipe verification |

## Verification & Tests

The tests use local fixtures for the campaign ledger, dossiers and random number generators. They run the Python verifier on temporary spreadsheets and CSV files without contacting Colab. From the repository root, use Node.js 22, pnpm 9 and Python 3.11 to reproduce the CI checks.

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python3 -m pip install numpy scipy openpyxl pymupdf
pnpm install --frozen-lockfile
pnpm typecheck
pnpm build
CI=1 NO_COLOR=1 pnpm test
```
