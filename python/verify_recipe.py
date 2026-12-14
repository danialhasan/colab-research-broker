#!/usr/bin/env python3
"""Sandboxed pure-math PRNG formula verifier for colab-research-broker.

Security guarantees:
- Strict HTTPS-only host allowlist enforced on initial URL AND every redirect.
- DNS resolution SSRF guard blocking private, loopback, link-local, and reserved IPs.
- 20 MB download cap and bounded memory / array size caps.
- Pure AST tree-walking evaluator (NEVER calls Python eval() or exec()).
- Zero attribute traversal, zero imports, zero file/OS access from expressions.
"""

from __future__ import annotations

import ast
import csv
import io
import ipaddress
import json
import math
import os
import re
import socket
import ssl
import sys
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

import numpy as np


ALLOWLISTED_HOSTS: frozenset[str] = frozenset(
    {
        "pmc-oa-opendata.s3.amazonaws.com",
        "static-content.springer.com",
        "zenodo.org",
        "figshare.com",
        "dataverse.harvard.edu",
        "journals.plos.org",
    }
)

MAX_DOWNLOAD_BYTES = 20 * 1024 * 1024  # 20 MB
MAX_EXPR_LENGTH = 300
MAX_AST_NODES = 128
MAX_AST_DEPTH = 16
MAX_SERIES_POINTS = 50_000
MAX_ABS_CONSTANT = 1e15
MAX_POWER_EXPONENT = 100.0


class SecurityError(ValueError):
    pass


def _validate_url_and_host(url: str) -> urllib.parse.ParseResult:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "https":
        raise SecurityError(f"Only https:// URLs are permitted (got scheme '{parsed.scheme}').")
    if parsed.username or parsed.password:
        raise SecurityError("URLs containing embedded credentials are forbidden.")
    if parsed.port not in (None, 443):
        raise SecurityError(f"Non-standard port {parsed.port} is forbidden.")
    host = (parsed.hostname or "").lower().rstrip(".")
    if host not in ALLOWLISTED_HOSTS:
        raise SecurityError(
            f"Host '{host}' is not in the allowlist: {sorted(ALLOWLISTED_HOSTS)}"
        )
    # SSRF / DNS-rebinding check
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise RuntimeError(f"DNS lookup failed for '{host}': {exc}") from exc
    if not infos:
        raise SecurityError(f"DNS lookup returned no addresses for '{host}'.")
    for info in infos:
        ip_str = info[4][0]
        ip_obj = ipaddress.ip_address(ip_str)
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise SecurityError(f"Host '{host}' resolved to disallowed IP address.")
    return parsed


class _StrictAllowlistRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        _validate_url_and_host(resolved)
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def _build_ssl_context() -> ssl.SSLContext:
    try:
        import certifi

        cafile = certifi.where()
        if cafile and os.path.exists(cafile):
            return ssl.create_default_context(cafile=cafile)
    except Exception:
        pass
    for candidate in ("/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt"):
        if os.path.exists(candidate):
            return ssl.create_default_context(cafile=candidate)
    return ssl.create_default_context()


def download_allowlisted_bytes(url: str, timeout_s: float = 15.0) -> tuple[bytes, str]:
    parsed = _validate_url_and_host(url)
    opener = urllib.request.build_opener(
        _StrictAllowlistRedirectHandler(),
        urllib.request.HTTPSHandler(context=_build_ssl_context()),
    )
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "colab-research-broker-verifier/0.1",
            "Accept": "*/*",
        },
    )
    with opener.open(req, timeout=timeout_s) as resp:
        final_url = resp.geturl()
        _validate_url_and_host(final_url)
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = resp.read(65_536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_DOWNLOAD_BYTES:
                raise SecurityError(f"Remote file exceeds maximum allowed size ({MAX_DOWNLOAD_BYTES} bytes).")
            chunks.append(chunk)
        filename = Path(urllib.parse.urlparse(final_url).path).name or Path(parsed.path).name or "data"
        return b"".join(chunks), filename


# ---------------------------------------------------------------------------
# Pure AST Numeric Evaluator (Zero eval/exec)
# ---------------------------------------------------------------------------

def _safe_round(arr: Any, decimals: Any = 0) -> Any:
    d = int(np.asarray(decimals).item())
    if d < -12 or d > 15:
        raise SecurityError("round decimals out of safe bounds [-12, 15].")
    return np.round(arr, d)


def _safe_clip(arr: Any, a_min: Any, a_max: Any) -> Any:
    return np.clip(arr, a_min, a_max)


def _safe_erf(arr: Any) -> Any:
    vec = np.vectorize(math.erf, otypes=[np.float64])
    return vec(np.asarray(arr, dtype=np.float64))


def _safe_erfc(arr: Any) -> Any:
    vec = np.vectorize(math.erfc, otypes=[np.float64])
    return vec(np.asarray(arr, dtype=np.float64))


SAFE_FUNCS: dict[str, Any] = {
    "abs": np.abs,
    "round": _safe_round,
    "floor": np.floor,
    "ceil": np.ceil,
    "trunc": np.trunc,
    "clip": _safe_clip,
    "minimum": np.minimum,
    "maximum": np.maximum,
    "min": np.min,
    "max": np.max,
    "sqrt": np.sqrt,
    "cbrt": np.cbrt,
    "exp": np.exp,
    "expm1": np.expm1,
    "log": np.log,
    "log1p": np.log1p,
    "log10": np.log10,
    "log2": np.log2,
    "sin": np.sin,
    "cos": np.cos,
    "tan": np.tan,
    "arcsin": np.arcsin,
    "arccos": np.arccos,
    "arctan": np.arctan,
    "sinh": np.sinh,
    "cosh": np.cosh,
    "tanh": np.tanh,
    "power": np.power,
    "sign": np.sign,
    "cumsum": np.cumsum,
    "diff": np.diff,
    "sort": np.sort,
    "where": np.where,
    "mean": np.mean,
    "std": np.std,
    "var": np.var,
    "median": np.median,
    "percentile": np.percentile,
    "quantile": np.quantile,
    "sum": np.sum,
    "prod": np.prod,
    "erf": _safe_erf,
    "erfc": _safe_erfc,
}

SAFE_KWARG_NAMES: frozenset[str] = frozenset({"decimals", "a_min", "a_max"})


def _assert_safe_ast(tree: ast.AST) -> None:
    node_count = 0
    for node in ast.walk(tree):
        node_count += 1
        if node_count > MAX_AST_NODES:
            raise SecurityError(f"Expression exceeds maximum AST complexity ({MAX_AST_NODES} nodes).")
        if isinstance(node, (ast.Import, ast.ImportFrom, ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp, ast.Await, ast.Yield, ast.YieldFrom, ast.NamedExpr)):
            raise SecurityError(f"Disallowed AST construct: {type(node).__name__}")
        if isinstance(node, ast.Name) and node.id.startswith("__"):
            raise SecurityError("Dunder identifiers are forbidden.")
        if isinstance(node, ast.Attribute):
            if node.attr.startswith("_"):
                raise SecurityError("Private/dunder attribute access is forbidden.")
            if not (isinstance(node.value, ast.Name) and node.value.id == "np" and node.attr in SAFE_FUNCS):
                raise SecurityError(f"Disallowed attribute access: '.{node.attr}'")


def parse_and_validate_expr(expr: str) -> ast.AST:
    expr = expr.strip()
    if not expr or len(expr) > MAX_EXPR_LENGTH:
        raise SecurityError(f"transform_expr must be 1..{MAX_EXPR_LENGTH} characters.")
    if "__" in expr or "\n" in expr or "\r" in expr or ";" in expr:
        raise SecurityError("transform_expr contains forbidden syntax characters or dunders.")

    try:
        tree = ast.parse(expr, mode="eval")
    except SyntaxError as exc:
        raise ValueError(f"Invalid mathematical expression syntax: {exc.msg}") from exc

    _assert_safe_ast(tree)
    return tree


def safe_eval_numpy_expr(expr: str, z: np.ndarray) -> np.ndarray:
    tree = parse_and_validate_expr(expr)

    env_names: dict[str, Any] = {
        "z": np.asarray(z, dtype=np.float64),
        "i": np.arange(len(z), dtype=np.float64),
        "n": float(len(z)),
        "pi": math.pi,
        "e": math.e,
        "inf": float("inf"),
    }

    def _eval(node: ast.AST, depth: int) -> Any:
        if depth > MAX_AST_DEPTH:
            raise SecurityError(f"Expression exceeds maximum nesting depth ({MAX_AST_DEPTH}).")

        if isinstance(node, ast.Expression):
            return _eval(node.body, depth + 1)

        if isinstance(node, ast.Constant):
            if isinstance(node.value, bool):
                return bool(node.value)
            if isinstance(node.value, (int, float)):
                val = float(node.value)
                if math.isnan(val) or (not math.isinf(val) and abs(val) > MAX_ABS_CONSTANT):
                    raise SecurityError("Numeric constant out of safe bounds.")
                return val
            raise SecurityError(f"Disallowed constant type: {type(node.value).__name__}")

        if isinstance(node, ast.Name):
            if node.id in env_names:
                return env_names[node.id]
            raise SecurityError(f"Unknown or disallowed variable name: '{node.id}'")

        if isinstance(node, ast.UnaryOp):
            operand = _eval(node.operand, depth + 1)
            if isinstance(node.op, ast.UAdd):
                return +operand
            if isinstance(node.op, ast.USub):
                return -operand
            raise SecurityError(f"Disallowed unary operator: {type(node.op).__name__}")

        if isinstance(node, ast.BinOp):
            left = _eval(node.left, depth + 1)
            right = _eval(node.right, depth + 1)
            if isinstance(node.op, ast.Add):
                return left + right
            if isinstance(node.op, ast.Sub):
                return left - right
            if isinstance(node.op, ast.Mult):
                return left * right
            if isinstance(node.op, ast.Div):
                return left / right
            if isinstance(node.op, ast.FloorDiv):
                return left // right
            if isinstance(node.op, ast.Mod):
                return left % right
            if isinstance(node.op, ast.Pow):
                r_arr = np.asarray(right, dtype=np.float64)
                if np.any(np.abs(r_arr) > MAX_POWER_EXPONENT):
                    raise SecurityError(f"Exponent exceeds safe bound (+/-{MAX_POWER_EXPONENT}).")
                return np.power(left, right)
            raise SecurityError(f"Disallowed binary operator: {type(node.op).__name__}")

        if isinstance(node, ast.Compare):
            left = _eval(node.left, depth + 1)
            acc = None
            for op, comp in zip(node.ops, node.comparators):
                right = _eval(comp, depth + 1)
                if isinstance(op, ast.Lt):
                    res = left < right
                elif isinstance(op, ast.LtE):
                    res = left <= right
                elif isinstance(op, ast.Gt):
                    res = left > right
                elif isinstance(op, ast.GtE):
                    res = left >= right
                elif isinstance(op, ast.Eq):
                    res = left == right
                elif isinstance(op, ast.NotEq):
                    res = left != right
                else:
                    raise SecurityError(f"Disallowed comparison operator: {type(op).__name__}")
                acc = res if acc is None else np.logical_and(acc, res)
                left = right
            return acc

        if isinstance(node, ast.Call):
            fn = None
            if isinstance(node.func, ast.Name) and node.func.id in SAFE_FUNCS:
                fn = SAFE_FUNCS[node.func.id]
            elif (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "np"
                and node.func.attr in SAFE_FUNCS
            ):
                fn = SAFE_FUNCS[node.func.attr]
            if fn is None:
                raise SecurityError("Disallowed function call in transform_expr.")
            args = []
            for a in node.args:
                if isinstance(a, ast.Starred):
                    raise SecurityError("Starred arguments are forbidden.")
                args.append(_eval(a, depth + 1))
            kwargs = {}
            for kw in node.keywords:
                if kw.arg is None or kw.arg not in SAFE_KWARG_NAMES:
                    raise SecurityError(f"Disallowed keyword argument: {kw.arg!r}")
                kwargs[kw.arg] = _eval(kw.value, depth + 1)
            return fn(*args, **kwargs)

        if isinstance(node, ast.Subscript):
            target = _eval(node.value, depth + 1)
            if not isinstance(target, np.ndarray):
                raise SecurityError("Subscript only permitted on numeric arrays.")
            sl = node.slice
            if isinstance(sl, ast.Slice):
                lower = int(_eval(sl.lower, depth + 1)) if sl.lower is not None else None
                upper = int(_eval(sl.upper, depth + 1)) if sl.upper is not None else None
                step = int(_eval(sl.step, depth + 1)) if sl.step is not None else None
                if step == 0:
                    raise ValueError("Slice step cannot be zero.")
                return target[slice(lower, upper, step)]
            idx = int(_eval(sl, depth + 1))
            return target[idx]

        if isinstance(node, (ast.Tuple, ast.List)):
            return [_eval(el, depth + 1) for el in node.elts]

        raise SecurityError(f"Disallowed AST node: {type(node).__name__}")

    with np.errstate(divide="ignore", invalid="ignore", over="ignore"):
        result = _eval(tree, 0)
    arr = np.asarray(result, dtype=np.float64)
    if arr.ndim == 0:
        arr = np.full(len(z), float(arr.item()), dtype=np.float64)
    if arr.ndim != 1:
        raise ValueError(f"transform_expr must evaluate to a 1-D vector (got shape {arr.shape}).")
    if len(arr) != len(z):
        raise ValueError(
            f"transform_expr output length ({len(arr)}) does not match target series length ({len(z)})."
        )
    return arr


# ---------------------------------------------------------------------------
# Spreadsheet / CSV / TSV Extraction
# ---------------------------------------------------------------------------

_SLICE_RE = re.compile(r"^(.*)\[(\d*):(\d*)\]$")
_A1_RANGE_RE = re.compile(r"^([A-Za-z]{1,3})(\d+):([A-Za-z]{1,3})(\d+)$")


def _col_letters_to_idx(letters: str) -> int:
    idx = 0
    for ch in letters.upper():
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return idx - 1  # 0-based


def _to_float_or_none(val: Any) -> float | None:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        f = float(val)
        return f if math.isfinite(f) else None
    s = str(val).strip()
    if not s or s.lower() in ("na", "n/a", "nan", "null", "none", "-", ""):
        return None
    s_clean = s.replace(",", "")
    try:
        f = float(s_clean)
        return f if math.isfinite(f) else None
    except ValueError:
        return None


def _load_table_rows(data: bytes, filename: str, sheet: str | None) -> list[list[Any]]:
    lower = filename.lower()
    if lower.endswith((".xlsx", ".xlsm")) or data[:2] == b"PK":
        import openpyxl

        wb = openpyxl.load_workbook(io.BytesIO(data), read_only=True, data_only=True)
        try:
            if sheet:
                if sheet in wb.sheetnames:
                    ws = wb[sheet]
                else:
                    # Case-insensitive fallback match
                    match = next((s for s in wb.sheetnames if s.strip().lower() == sheet.strip().lower()), None)
                    if match is None:
                        raise ValueError(f"Sheet '{sheet}' not found. Available sheets: {wb.sheetnames[:15]}")
                    ws = wb[match]
            else:
                ws = wb[wb.sheetnames[0]]
            rows: list[list[Any]] = []
            for row in ws.iter_rows(values_only=True):
                rows.append(list(row))
                if len(rows) >= MAX_SERIES_POINTS + 50:
                    break
            return rows
        finally:
            wb.close()

    # CSV / TSV fallback
    text = data.decode("utf-8-sig", errors="replace")
    delimiter = "\t" if lower.endswith(".tsv") else ","
    if delimiter == ",":
        first_line = text.splitlines()[0] if text.splitlines() else ""
        if first_line.count("\t") > first_line.count(","):
            delimiter = "\t"
    reader = csv.reader(io.StringIO(text), delimiter=delimiter)
    rows = []
    for row in reader:
        rows.append(list(row))
        if len(rows) >= MAX_SERIES_POINTS + 50:
            break
    return rows


def extract_target_series(rows: list[list[Any]], spec: str) -> np.ndarray:
    spec_str = spec.strip()
    slice_start: int | None = None
    slice_end: int | None = None
    m_slice = _SLICE_RE.match(spec_str)
    if m_slice:
        spec_str = m_slice.group(1).strip()
        slice_start = int(m_slice.group(2)) if m_slice.group(2) else None
        slice_end = int(m_slice.group(3)) if m_slice.group(3) else None

    values: list[float] = []

    # 1. Excel A1 range (e.g. B2:B221 or B2:Z2)
    m_a1 = _A1_RANGE_RE.match(spec_str)
    if m_a1:
        c1 = _col_letters_to_idx(m_a1.group(1))
        r1 = int(m_a1.group(2)) - 1
        c2 = _col_letters_to_idx(m_a1.group(3))
        r2 = int(m_a1.group(4)) - 1
        if r1 < 0 or r2 < r1 or c1 < 0 or c2 < c1:
            raise ValueError(f"Invalid A1 range: '{spec_str}'")
        for r in range(r1, min(r2 + 1, len(rows))):
            row = rows[r]
            for c in range(c1, min(c2 + 1, len(row))):
                fv = _to_float_or_none(row[c])
                if fv is not None:
                    values.append(fv)

    # 2. Explicit 1-based row index (e.g. row:5)
    elif spec_str.lower().startswith("row:"):
        row_num = int(spec_str.split(":", 1)[1].strip())
        row_idx = row_num - 1
        if row_idx < 0 or row_idx >= len(rows):
            raise ValueError(f"Row {row_num} out of bounds (table has {len(rows)} rows).")
        for cell in rows[row_idx]:
            fv = _to_float_or_none(cell)
            if fv is not None:
                values.append(fv)

    # 3. Explicit 0-based column index (e.g. col_index:2)
    elif spec_str.lower().startswith("col_index:"):
        col_idx = int(spec_str.split(":", 1)[1].strip())
        if col_idx < 0:
            raise ValueError("col_index must be >= 0.")
        for row in rows:
            if col_idx < len(row):
                fv = _to_float_or_none(row[col_idx])
                if fv is not None:
                    values.append(fv)

    # 4. Column header name ("col:<name>" or bare "<name>")
    else:
        col_name = spec_str[4:].strip() if spec_str.lower().startswith("col:") else spec_str
        target_low = col_name.strip().lower()
        header_row_idx: int | None = None
        col_idx: int | None = None

        # Search first 15 rows for matching column header
        for r_idx, row in enumerate(rows[:15]):
            for c_idx, cell in enumerate(row):
                if cell is None:
                    continue
                cell_s = str(cell).strip()
                if cell_s == col_name or cell_s.lower() == target_low:
                    header_row_idx = r_idx
                    col_idx = c_idx
                    break
            if col_idx is not None:
                break

        if col_idx is None or header_row_idx is None:
            sample_headers = [
                str(c).strip()
                for row in rows[:3]
                for c in row[:12]
                if c is not None and str(c).strip()
            ][:15]
            raise ValueError(
                f"Column '{col_name}' not found in header rows. Observed headers: {sample_headers}"
            )

        for row in rows[header_row_idx + 1 :]:
            if col_idx < len(row):
                fv = _to_float_or_none(row[col_idx])
                if fv is not None:
                    values.append(fv)

    if slice_start is not None or slice_end is not None:
        values = values[slice(slice_start, slice_end)]

    if not values:
        raise ValueError(f"Extracted 0 finite numeric values for spec '{spec}'.")
    if len(values) > MAX_SERIES_POINTS:
        values = values[:MAX_SERIES_POINTS]
    return np.asarray(values, dtype=np.float64)


def run_verification(payload: dict[str, Any]) -> dict[str, Any]:
    prng_dir = Path(payload["prng_forensics_dir"]).resolve()
    if str(prng_dir) not in sys.path:
        sys.path.insert(0, str(prng_dir))
    from src.generators import generate_stream

    url = str(payload["source_url_allowlisted"])
    sheet = payload.get("sheet") or None
    col_or_row_spec = str(payload["col_or_row_spec"])
    prng_engine = str(payload["prng_engine"])
    seed = int(payload["seed"])
    offset = int(payload["offset"])
    transform_expr = str(payload["transform_expr"])
    atol = float(payload.get("atol", 1e-6))

    # Always validate expression AST BEFORE performing any network or disk I/O!
    parse_and_validate_expr(transform_expr)

    # Always validate URL allowlist AND expression safety first (even in fixture test mode!)
    if os.environ.get("BROKER_ALLOW_TEST_FIXTURE") == "1" and payload.get("local_fixture_path"):
        # Still verify URL hostname allowlist format without DNS for deterministic offline unit tests
        parsed = urllib.parse.urlparse(url)
        host = (parsed.hostname or "").lower().rstrip(".")
        if parsed.scheme.lower() != "https" or host not in ALLOWLISTED_HOSTS:
            raise SecurityError(f"Host '{host}' is not in the allowlist: {sorted(ALLOWLISTED_HOSTS)}")
        fixture_path = Path(str(payload["local_fixture_path"])).resolve()
        raw_bytes = fixture_path.read_bytes()
        filename = fixture_path.name
    else:
        raw_bytes, filename = download_allowlisted_bytes(url)

    rows = _load_table_rows(raw_bytes, filename, sheet)
    y_obs = extract_target_series(rows, col_or_row_spec)

    total_len = offset + len(y_obs)
    if total_len > 200_000:
        raise ValueError(f"offset + series length ({total_len}) exceeds maximum 200,000.")

    stream = generate_stream(prng_engine, seed, total_len)
    z = stream[offset : offset + len(y_obs)]
    y_pred = safe_eval_numpy_expr(transform_expr, z)

    if not np.all(np.isfinite(y_pred)):
        raise ValueError("transform_expr produced NaN or Inf values.")

    abs_errs = np.abs(y_obs - y_pred)
    matched_cells = int(np.sum(abs_errs <= atol))
    total_cells = int(len(y_obs))
    exact_match_ratio = float(matched_cells / total_cells)
    max_abs_err = float(np.max(abs_errs))
    rms_err = float(np.sqrt(np.mean(abs_errs**2)))

    if total_cells >= 2 and float(np.std(y_obs)) > 0.0 and float(np.std(y_pred)) > 0.0:
        pearson_r = float(np.corrcoef(y_obs, y_pred)[0, 1])
    elif max_abs_err <= atol:
        pearson_r = 1.0
    else:
        pearson_r = 0.0

    if matched_cells == total_cells and abs(pearson_r) >= 0.99999:
        verdict = "EXACT_MATCH"
    elif exact_match_ratio >= 0.95 or abs(pearson_r) >= 0.999:
        verdict = "STRONG_MATCH"
    elif exact_match_ratio >= 0.50 or abs(pearson_r) >= 0.90:
        verdict = "PARTIAL_MATCH"
    else:
        verdict = "NO_MATCH"

    sample_n = min(8, total_cells)
    sample_comparison = [
        {
            "index": idx,
            "observed": float(y_obs[idx]),
            "predicted": float(y_pred[idx]),
            "abs_err": float(abs_errs[idx]),
        }
        for idx in range(sample_n)
    ]

    return {
        "matched_cells": matched_cells,
        "total_cells": total_cells,
        "exact_match_ratio": round(exact_match_ratio, 6),
        "max_abs_err": max_abs_err,
        "rms_err": rms_err,
        "pearson_r": pearson_r,
        "verdict": verdict,
        "atol_used": atol,
        "sample_comparison": sample_comparison,
    }


def main() -> int:
    try:
        raw_stdin = sys.stdin.read()
        payload = json.loads(raw_stdin)
        result = run_verification(payload)
        sys.stdout.write(json.dumps({"ok": True, "result": result}) + "\n")
        return 0
    except SecurityError as exc:
        sys.stdout.write(
            json.dumps({"ok": False, "error_type": "security", "message": str(exc)}) + "\n"
        )
        return 2
    except Exception as exc:
        sys.stdout.write(
            json.dumps(
                {
                    "ok": False,
                    "error_type": "verification",
                    "message": f"{type(exc).__name__}: {exc}",
                }
            )
            + "\n"
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
