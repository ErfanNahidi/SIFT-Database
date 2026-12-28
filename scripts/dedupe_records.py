#!/usr/bin/env python3
import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path


def load_records(folder):
    records = []
    for path in sorted(folder.rglob("*.json")):
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            print(f"Skipping {path}: {error}", file=sys.stderr)
            continue
        if isinstance(record, dict) and isinstance(record.get("data"), dict):
            record["_path"] = path
            records.append(record)
    return records


def main():
    parser = argparse.ArgumentParser(description="Find and remove records with identical descriptions")
    parser.add_argument("folder", type=Path, help="Folder to scan, e.g. data/vulnerabilities/2026/12/28")
    parser.add_argument("--dry-run", action="store_true", help="Only show duplicates without deleting")
    parser.add_argument("--keep", choices=["oldest", "newest"], default="oldest", help="Which record to keep per group")
    args = parser.parse_args()

    if not args.folder.is_dir():
        parser.error(f"{args.folder} is not a directory")

    groups = defaultdict(list)
    for record in load_records(args.folder):
        description = (record["data"].get("description") or "").strip()
        if description:
            groups[description].append(record)

    duplicates = {description: members for description, members in groups.items() if len(members) > 1}
    if not duplicates:
        print("No duplicate descriptions found.")
        return 0

    total_removable = sum(len(members) - 1 for members in duplicates.values())
    print(f"Found {len(duplicates)} duplicate group(s), {total_removable} record(s) can be removed.\n")

    keep_index = 0 if args.keep == "oldest" else -1
    to_delete = []
    for i, (description, members) in enumerate(sorted(duplicates.items()), 1):
        members.sort(key=lambda r: (r.get("published_at") or "", r.get("record_id") or ""))
        keeper = members[keep_index]
        removed = [m for m in members if m is not keeper]
        to_delete.extend(removed)
        print(f"{i}. {len(members)} records:")
        print(f"   KEEP: {keeper['record_id']}  ({keeper['_path']})")
        for record in removed:
            print(f"   DEL : {record['record_id']}  ({record['_path']})")
        print(f"   \"{description[:120]}...\"\n")

    if args.dry_run:
        print("Dry run: nothing deleted.")
        return 0

    answer = input(f"Delete {len(to_delete)} record(s)? [y/N] ").strip().lower()
    if answer not in ("y", "yes"):
        print("Cancelled.")
        return 0

    for record in to_delete:
        record["_path"].unlink()
    for folder in sorted({r["_path"].parent for r in to_delete}, reverse=True):
        if not any(folder.iterdir()):
            folder.rmdir()
    print(f"Deleted {len(to_delete)} record(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
