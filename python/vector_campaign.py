"""Bridge broker PDF scans to the existing Colab lifecycle and CU watchdog."""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import sys
import tarfile
import tempfile

# The broker sets cwd to PRNG_FORENSICS_DIR. Import only the local campaign
# driver here. The PDF and GPU dependencies run on the assigned VM.
sys.path.insert(0, str(Path.cwd() / "src"))
import colab_campaign as campaign

SOURCES = {"arxiv_vector", "biorxiv_vector", "natcomms_vector", "elife_vector"}


def add_bytes(archive, name, data):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    archive.addfile(info, io.BytesIO(data))


def build_vector_bundle(dest, args):
    # run_campaign calls this before creating a Colab session. Keep the stock
    # driver as an importable module so the remote adapter can reuse its scan loop.
    with tarfile.open(dest, "w:gz") as archive:
        for path in sorted(campaign.SRC_DIR.glob("*.py")):
            archive.add(path, f"src/{path.name}")
        archive.add(campaign.PROJECT_ROOT / "blindspots.json", "blindspots.json")
        archive.add(Path(__file__).with_name("vector_pipeline.py"), "remote_pipeline.py")
        add_bytes(archive, "pipeline.py", campaign.REMOTE_PIPELINE_TEMPLATE.encode())
        plan = dict(manifest_sha256=args.manifest_sha256, protocol_sha256=args.protocol_sha256)
        add_bytes(archive, "vector_plan.json", json.dumps(plan).encode())
        if args.manifest_sha256:
            # Descriptor 3 is the broker's verified file. Snapshot it privately
            # and verify the snapshot in case of an in-place edit after admission.
            with os.fdopen(3, "rb") as source, tempfile.TemporaryFile() as snapshot:
                digest = hashlib.sha256()
                for block in iter(lambda: source.read(1024 * 1024), b""):
                    snapshot.write(block)
                    digest.update(block)
                if digest.hexdigest() != args.manifest_sha256:
                    raise ValueError("Registered manifest changed before launch")
                info = tarfile.TarInfo("features.jsonl")
                info.size = snapshot.tell()
                snapshot.seek(0)
                archive.addfile(info, snapshot)
    return dest


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--sources")
    inputs.add_argument("--manifest-sha256")
    parser.add_argument("--protocol-sha256")
    parser.add_argument("--limit-per-source", type=int)
    parser.add_argument("--stage", required=True)
    parser.add_argument("--engines", choices=("core", "extended"), required=True)
    parser.add_argument("--seed-tier", choices=("high_yield", "tier_smoke", "tier_common", "tier_gpu_wide"), required=True)
    parser.add_argument("--gpus", default="L4,T4,A100,G4,H100")
    parser.add_argument("--stream-length", type=int, required=True)
    parser.add_argument("--cu-cap", type=float, required=True)
    parser.add_argument("--cfg", required=True)
    parser.add_argument("--session", required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9_-]{3,40}", args.stage) or args.session != f"broker-{args.stage}":
        parser.error("Invalid broker stage or session")
    if not 0.5 <= args.cu_cap <= 100 or not 4096 <= args.stream_length <= 2097152:
        parser.error("Invalid budget or stream length")
    for digest in (args.manifest_sha256, args.protocol_sha256):
        if digest is not None and not re.fullmatch(r"[a-f0-9]{64}", digest):
            parser.error("Invalid SHA-256")
    if args.sources is not None and (not set(args.sources.split(",")) <= SOURCES
                                     or not 1 <= (args.limit_per_source or 0) <= 5000):
        parser.error("Expected vector sources and a bounded limit")

    # Only the bundle changes. The upstream campaign still controls allocation,
    # polling, checkpoint recovery, CU accounting, receipts and teardown.
    def build_bundle(dest, include_fixtures=False):
        return build_vector_bundle(dest, args)

    campaign.build_bundle = build_bundle
    with tempfile.TemporaryDirectory(prefix="broker-vector-") as private_dir:
        tempfile.tempdir = private_dir
        gpus = tuple(g.strip().upper() for g in args.gpus.split(",") if g.strip())
        result = campaign.run_campaign(
            stage_name=args.stage, sources=args.sources or "registered_manifest",
            limit_per_source=args.limit_per_source or 1, engines=args.engines,
            seed_tier=args.seed_tier, stream_length=args.stream_length, deep_offset=True,
            gpus=gpus, cu_cap=args.cu_cap, cfg=args.cfg, session_name=args.session,
        )
    return (result.get("remote_exec") or {}).get("exit_code") or 0


if __name__ == "__main__":
    raise SystemExit(main())
