"""Colab entrypoint for the broker's PDF bundle. Use the stock GPU scan loop."""

import hashlib
import json
import sys

import pipeline


def main():
    plan = json.loads((pipeline.ROOT / "vector_plan.json").read_text())
    expected = plan["manifest_sha256"]

    def harvest(source, limit, out_dir, blindspots, **_):
        manifest = out_dir / "manifest.jsonl"
        if expected:
            return ["cp", str(pipeline.ROOT / "features.jsonl"), str(manifest)]
        return [
            sys.executable, "-u", str(pipeline.ROOT / "src/vector_pdf_harvester.py"),
            "--sources", source, "--limit-per-source", str(limit),
            "--out-manifest", str(manifest), "--summary-out", str(out_dir / "harvest_summary.json"),
            "--blindspots", str(blindspots),
        ]

    def find_manifest(corpus_dir):
        # Never fall back to scanning a directory or a partial registered file.
        manifest = corpus_dir / "manifest.jsonl"
        if not manifest.is_file():
            raise ValueError("Missing PDF feature manifest")
        if expected:
            digest = hashlib.sha256()
            with manifest.open("rb") as source:
                for block in iter(lambda: source.read(1024 * 1024), b""):
                    digest.update(block)
            if digest.hexdigest() != expected:
                raise ValueError("Transferred manifest does not match the approved digest")
        return manifest

    pipeline.build_harvester_cmd = harvest
    pipeline.find_manifest = find_manifest
    pipeline.write_json(pipeline.RESULTS / "vector_plan.json", plan)
    return pipeline.main()


if __name__ == "__main__":
    rc = 1
    try:
        rc = main()
    finally:
        pipeline.EXIT_FILE.write_text(f"{rc}\n")
    raise SystemExit(rc)
