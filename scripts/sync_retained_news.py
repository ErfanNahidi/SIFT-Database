#!/usr/bin/env python3
import argparse
import hashlib
import json
import os
import subprocess
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path


def get_worker_json(api_url, path):
    result = subprocess.run(
        [
            "curl", "-fsS", "--max-time", "90",
            "-H", "Accept: application/json",
            "-H", "User-Agent: SIFT-Database-Mirror/1.0",
            f"{api_url.rstrip('/')}{path}",
        ],
        check=True,
        capture_output=True,
        timeout=100,
    )
    return json.loads(result.stdout.decode("utf-8"))


def fetch_worker_records(api_url):
    records = []
    cursor = None
    while True:
        params = {"limit": "100"}
        if cursor:
            params["cursor"] = cursor
        path = f"/v1/records?{urllib.parse.urlencode(params)}"
        payload = get_worker_json(api_url, path)
        page = payload.get("records")
        if not isinstance(page, list):
            raise RuntimeError("Cloudflare API response does not contain a records array")
        records.extend(page)
        cursor = payload.get("next_cursor")
        if not cursor:
            return records


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def main():
    parser = argparse.ArgumentParser(description="Mirror Cloudflare records and prune records older than retention")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--api-url", default=os.environ.get("SIFT_API_URL", "https://sift.crowofjudgment.ir"))
    parser.add_argument("--retention-days", type=int, default=30)
    args = parser.parse_args()

    now = datetime.now(timezone.utc)
    manifest = get_worker_json(args.api_url, "/v1/manifest")
    remote_version = manifest.get("dataset_version", 0)
    mirror_version_path = args.root / "manifests" / "cloudflare-version.txt"
    if mirror_version_path.exists() and remote_version > 0:
        mirrored_version = mirror_version_path.read_text(encoding="utf-8").strip()
        if mirrored_version == str(remote_version):
            print(f"Cloudflare dataset version {remote_version} is already mirrored")
            return
    cutoff = now - timedelta(days=args.retention_days)
    records = fetch_worker_records(args.api_url)

    data_dir = args.root / "data" / "vulnerabilities"
    data_dir.mkdir(parents=True, exist_ok=True)
    retained_ids = set()
    updated = 0
    for record in records:
        record_id = record.get("record_id")
        collected_at = record.get("collected_at")
        if not record_id or not collected_at:
            continue
        try:
            collected = datetime.fromisoformat(collected_at.replace("Z", "+00:00"))
        except ValueError:
            continue
        if collected < cutoff:
            continue
        retained_ids.add(record_id)
        target = data_dir / f"{record_id}.json"
        old = json.loads(target.read_text(encoding="utf-8")) if target.exists() else None
        if old and old.get("data", {}).get("patch_info") and not record.get("data", {}).get("patch_info"):
            record.setdefault("data", {})["patch_info"] = old["data"]["patch_info"]
        # Normalize the hash after preserving the independently enriched OSV
        # metadata, using the same canonical representation as dataset builds.
        record["content_hash"] = hashlib.sha256(canonical_json(record.get("data", {}))).hexdigest()
        if old != record:
            target.write_text(json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            updated += 1

    removed = 0
    for path in data_dir.rglob("*.json"):
        record = json.loads(path.read_text(encoding="utf-8"))
        if "nvd" in record.get("source_ids", []) and record.get("record_id") not in retained_ids:
            path.unlink()
            removed += 1

    mirror_version_path.parent.mkdir(parents=True, exist_ok=True)
    mirror_version_path.write_text(f"{remote_version}\n", encoding="utf-8")
    print(f"Received {len(records)} Cloudflare record(s); updated {updated}; removed {removed} expired or absent record(s)")


if __name__ == "__main__":
    main()
