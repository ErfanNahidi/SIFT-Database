#!/usr/bin/env python3
import argparse
import hashlib
import json
import os
import re
import subprocess
import urllib.parse
from datetime import date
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


def record_path(data_dir, record):
    record_id = record.get("record_id")
    if not isinstance(record_id, str) or not re.fullmatch(r"[A-Za-z0-9._-]+", record_id):
        raise RuntimeError("Cloudflare returned a record with an unsafe or missing record_id")
    published_at = record.get("published_at")
    try:
        published = date.fromisoformat(published_at[:10])
    except (TypeError, ValueError, IndexError):
        raise RuntimeError(f"Cloudflare returned {record_id} without a valid published_at date")
    record_type = record.get("record_type", "vulnerability")
    if record_type not in {"vulnerability", "advisory"}:
        raise RuntimeError(f"Cloudflare returned {record_id} with unsupported record_type {record_type!r}")
    category = "vulnerabilities" if record_type == "vulnerability" else "advisories"
    return data_dir.parent / category / f"{published.year:04d}" / f"{published.month:02d}" / f"{published.day:02d}" / f"{record_id}.json"


def main():
    parser = argparse.ArgumentParser(description="Mirror all permanently retained Cloudflare records")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--api-url", default=os.environ.get("SIFT_API_URL", "https://sift-intelligence-api.erfannahidi20.workers.dev"))
    args = parser.parse_args()

    manifest = get_worker_json(args.api_url, "/v1/manifest")
    remote_version = manifest.get("dataset_version", 0)
    mirror_version_path = args.root / "manifests" / "cloudflare-version.txt"
    if mirror_version_path.exists() and remote_version > 0:
        mirrored_version = mirror_version_path.read_text(encoding="utf-8").strip()
        flat_record_files = list((args.root / "data").glob("*/*.json"))
        if mirrored_version == str(remote_version) and not flat_record_files:
            print(f"Cloudflare dataset version {remote_version} is already mirrored")
            return
    records = fetch_worker_records(args.api_url)

    data_dir = args.root / "data" / "vulnerabilities"
    data_dir.mkdir(parents=True, exist_ok=True)
    existing_by_id = {}
    for path in (args.root / "data").rglob("*.json"):
        try:
            previous = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        record_id = previous.get("record_id") if isinstance(previous, dict) else None
        if record_id:
            existing_by_id.setdefault(record_id, []).append(path)
    updated = 0
    for record in records:
        record_id = record.get("record_id")
        if not record_id:
            continue
        target = record_path(data_dir, record)
        old_paths = existing_by_id.get(record_id, [])
        target.parent.mkdir(parents=True, exist_ok=True)
        old = None
        for old_path in sorted(old_paths, key=lambda path: (path != target, path.as_posix())):
            candidate = json.loads(old_path.read_text(encoding="utf-8"))
            if old is None or (not old.get("data", {}).get("patch_info") and candidate.get("data", {}).get("patch_info")):
                old = candidate
        if old and old.get("data", {}).get("patch_info") and not record.get("data", {}).get("patch_info"):
            record.setdefault("data", {})["patch_info"] = old["data"]["patch_info"]
        # Normalize the hash after preserving the independently enriched OSV
        # metadata, using the same canonical representation as dataset builds.
        record["content_hash"] = hashlib.sha256(canonical_json(record.get("data", {}))).hexdigest()
        if old != record or not target.exists():
            target.write_text(json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            updated += 1
        for old_path in old_paths:
            if old_path != target and old_path.exists():
                old_path.unlink()

    mirror_version_path.parent.mkdir(parents=True, exist_ok=True)
    mirror_version_path.write_text(f"{remote_version}\n", encoding="utf-8")
    print(f"Received {len(records)} permanently retained record(s); updated {updated}; no historical records removed")


if __name__ == "__main__":
    main()
