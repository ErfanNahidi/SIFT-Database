#!/usr/bin/env python3
import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_file(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def load_records(root):
    records = []
    for path in sorted((root / "data").rglob("*.json")):
        record = json.loads(path.read_text(encoding="utf-8"))
        record = dict(record)
        record["content_hash"] = hashlib.sha256(canonical_json(record["data"])).hexdigest()
        records.append(record)
    return sorted(records, key=lambda record: record["record_id"])


def main():
    parser = argparse.ArgumentParser(description="Build SIFT public snapshots and deltas")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--dataset-version", type=int, default=1)
    parser.add_argument("--generated-at")
    args = parser.parse_args()

    if args.dataset_version < 1:
        parser.error("--dataset-version must be at least 1")

    root = args.root
    records = load_records(root)
    generated_at = args.generated_at or datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

    snapshot_rel = Path("snapshots") / "latest.json"
    delta_rel = Path("deltas") / f"update-{args.dataset_version}.json"
    snapshot_path = root / snapshot_rel
    delta_path = root / delta_rel

    write_json(snapshot_path, {
        "schema_version": "1.0",
        "dataset_version": args.dataset_version,
        "generated_at": generated_at,
        "records": records,
    })
    write_json(delta_path, {
        "schema_version": "1.0",
        "dataset_version": args.dataset_version,
        "generated_at": generated_at,
        "operations": [{"op": "upsert", "record": record} for record in records],
    })

    files = []
    for relative in (snapshot_rel, delta_rel):
        path = root / relative
        files.append({"path": relative.as_posix(), "size": path.stat().st_size, "sha256": sha256_file(path)})

    manifest_rel = Path("manifests") / "manifest.json"
    manifest = {
        "dataset": "sift-intelligence",
        "schema_version": "1.0",
        "dataset_version": args.dataset_version,
        "generated_at": generated_at,
        "checksum_algorithm": "sha256",
        "latest_snapshot": snapshot_rel.as_posix(),
        "latest_delta": delta_rel.as_posix(),
        "minimum_client_version": 1,
        "files": files,
    }
    write_json(root / manifest_rel, manifest)

    checksum_lines = [f"{item['sha256']}  {item['path']}" for item in files]
    (root / "manifests" / "checksums.txt").write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")

    print(f"Built dataset version {args.dataset_version} with {len(records)} record(s)")


if __name__ == "__main__":
    main()
