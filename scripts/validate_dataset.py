#!/usr/bin/env python3
import argparse
import hashlib
import json
import sys
from datetime import date, datetime
from pathlib import Path

REQUIRED_ENVELOPE = {
    "schema_version", "record_id", "record_type", "source_ids",
    "published_at", "updated_at", "collected_at", "content_hash", "data",
}


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def parse_timestamp(value):
    if not isinstance(value, str):
        raise ValueError("timestamp must be a string")
    datetime.fromisoformat(value.replace("Z", "+00:00"))


def validate_record(record, path):
    errors = []
    if not isinstance(record, dict):
        return [f"{path}: record must be a JSON object"]

    missing = REQUIRED_ENVELOPE - record.keys()
    if missing:
        errors.append(f"{path}: missing fields: {', '.join(sorted(missing))}")

    if record.get("schema_version") != "1.0":
        errors.append(f"{path}: schema_version must be 1.0")
    if record.get("record_type") not in {"vulnerability", "advisory"}:
        errors.append(f"{path}: unsupported record_type")
    if not isinstance(record.get("source_ids"), list) or not record["source_ids"]:
        errors.append(f"{path}: source_ids must be a non-empty array")

    for field in ("published_at", "updated_at", "collected_at"):
        try:
            parse_timestamp(record.get(field))
        except (TypeError, ValueError):
            errors.append(f"{path}: {field} must be an ISO-8601 timestamp")

    if isinstance(record.get("published_at"), str) and record.get("record_type") in {"vulnerability", "advisory"}:
        try:
            published = date.fromisoformat(record["published_at"][:10])
            category = "vulnerabilities" if record["record_type"] == "vulnerability" else "advisories"
            expected = Path("data") / category / f"{published.year:04d}" / f"{published.month:02d}" / f"{published.day:02d}"
            if Path(path).parent != expected:
                errors.append(f"{path}: expected date-partitioned path under {expected.as_posix()}")
        except ValueError:
            errors.append(f"{path}: published_at must begin with a valid YYYY-MM-DD date")

    data = record.get("data")
    if not isinstance(data, dict):
        errors.append(f"{path}: data must be an object")
    else:
        expected_hash = hashlib.sha256(canonical_json(data)).hexdigest()
        if record.get("content_hash") != expected_hash:
            errors.append(f"{path}: content_hash does not match canonical data")

    if record.get("record_type") == "vulnerability" and isinstance(data, dict):
        required = {"title", "description", "status", "severity", "affected_products", "references"}
        missing_data = required - data.keys()
        if missing_data:
            errors.append(f"{path}: vulnerability data missing: {', '.join(sorted(missing_data))}")
        if not isinstance(data.get("affected_products"), list):
            errors.append(f"{path}: affected_products must be an array")
        if not isinstance(data.get("references"), list):
            errors.append(f"{path}: references must be an array")
        if "affected_versions" in data and not isinstance(data["affected_versions"], list):
            errors.append(f"{path}: affected_versions must be an array")
        if "patch_info" in data and not isinstance(data["patch_info"], dict):
            errors.append(f"{path}: patch_info must be an object")

    return errors


def main():
    parser = argparse.ArgumentParser(description="Validate SIFT public dataset records")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()

    files = sorted((args.root / "data").rglob("*.json"))
    if not files:
        print("No public dataset records found", file=sys.stderr)
        return 1

    all_errors = []
    for path in files:
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
            all_errors.extend(validate_record(record, path.relative_to(args.root)))
        except json.JSONDecodeError as error:
            all_errors.append(f"{path.relative_to(args.root)}: invalid JSON: {error}")

    if all_errors:
        print("Validation failed:", file=sys.stderr)
        for error in all_errors:
            print(f"- {error}", file=sys.stderr)
        return 1

    print(f"Validated {len(files)} public dataset record(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
