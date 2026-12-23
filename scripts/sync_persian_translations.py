#!/usr/bin/env python3
import json
import os
import urllib.parse
import urllib.request
from pathlib import Path


def get_json(url):
    request = urllib.request.Request(url, headers={
        "Accept": "application/json",
        "User-Agent": "SIFT-Database-Mirror/1.0",
    })
    with urllib.request.urlopen(request, timeout=90) as response:
        return json.load(response)


def main():
    root = Path(__file__).resolve().parents[1]
    api = os.environ.get("SIFT_API_URL", "https://api.siftapp.ir").rstrip("/")
    translations = []
    cursor = None
    while True:
        params = {"limit": "500"}
        if cursor:
            params["cursor"] = cursor
        payload = get_json(f"{api}/v1/translations/fa?{urllib.parse.urlencode(params)}")
        page = payload.get("translations")
        if not isinstance(page, list):
            raise RuntimeError("Cloudflare translation API did not return translations")
        translations.extend(page)
        cursor = payload.get("next_cursor")
        if not cursor:
            break

    output = root / "translations" / "fa" / "latest.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    existing = []
    if output.exists():
        try:
            previous = json.loads(output.read_text(encoding="utf-8"))
            if isinstance(previous, dict) and isinstance(previous.get("translations"), list):
                existing = previous["translations"]
        except (OSError, json.JSONDecodeError):
            existing = []
    merged = {
        item["record_id"]: item
        for item in existing
        if isinstance(item, dict) and isinstance(item.get("record_id"), str)
    }
    for item in translations:
        if isinstance(item, dict) and isinstance(item.get("record_id"), str):
            merged[item["record_id"]] = item
    all_translations = [merged[key] for key in sorted(merged)]
    output.write_text(json.dumps({
        "schema_version": "1.0",
        "language": "fa",
        "generated_at": max((item.get("translated_at", "") for item in all_translations), default=""),
        "translations": all_translations,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Merged {len(translations)} current translation(s); retained {len(all_translations)} total on GitHub")


if __name__ == "__main__":
    main()
