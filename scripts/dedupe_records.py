#!/usr/bin/env python3
import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

CYAN, GREEN, YELLOW, RED, BOLD, DIM, RESET = "\033[36m", "\033[32m", "\033[33m", "\033[31m", "\033[1m", "\033[2m", "\033[0m"


def color(code, text):
    return f"{code}{text}{RESET}" if sys.stdout.isatty() else text


def pick_folder(root):
    """Navigate the date tree with a numbered menu."""
    current = root
    while True:
        folders = sorted((p for p in current.iterdir() if p.is_dir()), reverse=True)
        if not folders:
            return current
        print(f"\n{color(BOLD, str(current))}")
        for i, p in enumerate(folders, 1):
            print(f"  {color(CYAN, f'{i}.')} {p.name}")
        print(f"  {color(YELLOW, '0.')} Use this folder")
        try:
            choice = input(f"{color(BOLD, '>')} Select: ").strip()
        except (EOFError, KeyboardInterrupt):
            return None
        if choice == "0":
            return current
        if choice.isdigit() and 1 <= int(choice) <= len(folders):
            current = folders[int(choice) - 1]
        else:
            print(color(RED, "Invalid choice."))


def main():
    parser = argparse.ArgumentParser(description="Find and remove records with identical descriptions")
    parser.add_argument("folder", type=Path, nargs="?", help="Folder to scan (interactive picker if omitted)")
    parser.add_argument("--dry-run", action="store_true", help="Only show duplicates without deleting")
    parser.add_argument("--keep", choices=["oldest", "newest"], default="oldest", help="Which record to keep per group")
    parser.add_argument("--all", action="store_true", help="Delete all duplicates without asking")
    args = parser.parse_args()

    root = Path(__file__).resolve().parents[1] / "data" / "vulnerabilities"
    folder = args.folder
    if folder is None:
        if not root.is_dir():
            parser.error(f"{root} not found; pass the folder as an argument")
        folder = pick_folder(root)
        if folder is None:
            print("Cancelled.")
            return 0
    folder = folder.resolve()
    if not folder.is_dir():
        parser.error(f"{folder} is not a directory")

    print(f"\n{color(BOLD, 'Scanning')}: {folder}\n")
    groups = defaultdict(list)
    total = 0
    for path in sorted(folder.rglob("*.json")):
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(record, dict) and isinstance(record.get("data"), dict):
            total += 1
            description = (record["data"].get("description") or "").strip()
            if description:
                record["_path"] = path
                groups[description].append(record)

    duplicates = {d: m for d, m in groups.items() if len(m) > 1}
    print(f"{color(CYAN, str(total))} records scanned, "
          f"{color(YELLOW if duplicates else GREEN, str(len(duplicates)))} duplicate group(s) found\n")

    if not duplicates:
        print(color(GREEN, "No duplicates. Nothing to do."))
        return 0

    removable = sum(len(m) - 1 for m in duplicates.values())
    keep_index = 0 if args.keep == "oldest" else -1
    repo_root = Path(__file__).resolve().parents[1]

    def show_path(record):
        try:
            return str(record["_path"].relative_to(repo_root / "data" / "vulnerabilities"))
        except ValueError:
            return str(record["_path"])

    plan = []
    for i, (description, members) in enumerate(sorted(duplicates.items()), 1):
        members.sort(key=lambda r: (r.get("published_at") or "", r.get("record_id") or ""))
        keeper = members[keep_index]
        removed = [m for m in members if m is not keeper]
        plan.append((keeper, removed, description))
        print(f"{color(BOLD, f'{i}.')} {len(members)} records")
        print(f"   {color(GREEN, 'KEEP')} {keeper['record_id']}  {color(DIM, show_path(keeper))}")
        for record in removed:
            print(f"   {color(RED, 'DEL ')} {record['record_id']}  {color(DIM, show_path(record))}")
        one_line = " ".join(description.split())
        print(f"   {color(DIM, chr(34) + (one_line[:110] + '...' if len(one_line) > 110 else one_line) + chr(34))}\n")

    if args.dry_run:
        print(color(YELLOW, f"Dry run: {removable} record(s) would be deleted."))
        return 0

    if not args.all:
        answer = input(f"Delete {color(BOLD, str(removable))} record(s)? [y/N] ").strip().lower()
        if answer not in ("y", "yes"):
            print("Cancelled.")
            return 0

    deleted = 0
    for keeper, removed, _ in plan:
        for record in removed:
            record["_path"].unlink()
            deleted += 1
        for parent in {r["_path"].parent for r in removed}:
            if not any(parent.iterdir()):
                parent.rmdir()
    print(color(GREEN, f"Deleted {deleted} record(s)."))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
