#!/usr/bin/env python3
import argparse
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_NOTICE = "This product uses data from the NVD API but is not endorsed or certified by the NVD."


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


class NvdConnector:
    def __init__(self, api_key=None, timeout=30, sleep_seconds=6.0, opener=None):
        self.api_key = api_key
        self.timeout = timeout
        self.sleep_seconds = sleep_seconds
        self.opener = opener or urllib.request.urlopen

    def fetch(self, params, max_attempts=4):
        query = urllib.parse.urlencode(params)
        url = f"{NVD_API_URL}?{query}" if query else NVD_API_URL
        headers = {"Accept": "application/json", "User-Agent": "SIFT-Database/1.0"}
        if self.api_key:
            headers["apiKey"] = self.api_key

        for attempt in range(max_attempts):
            request = urllib.request.Request(url, headers=headers, method="GET")
            try:
                with self.opener(request, timeout=self.timeout) as response:
                    return json.loads(response.read().decode("utf-8"))
            except urllib.error.HTTPError as error:
                if error.code not in (429, 500, 502, 503, 504) or attempt == max_attempts - 1:
                    error.close()
                    raise
                error.close()
                time.sleep(self.sleep_seconds * (2 ** attempt))
            except urllib.error.URLError:
                if attempt == max_attempts - 1:
                    raise
                time.sleep(self.sleep_seconds * (2 ** attempt))

    def fetch_all(self, params, max_attempts=4):
        combined = []
        next_index = int(params.get("startIndex", 0))

        while True:
            page_params = dict(params)
            page_params["startIndex"] = next_index
            payload = self.fetch(page_params, max_attempts=max_attempts)
            combined.extend(payload.get("vulnerabilities", []))

            total = int(payload.get("totalResults", len(combined)))
            next_index = int(payload.get("startIndex", next_index)) + int(payload.get("resultsPerPage", len(combined)))
            if next_index >= total:
                break
            if self.sleep_seconds:
                time.sleep(self.sleep_seconds)

        return combined


def best_cvss(metrics):
    for metric_name in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(metric_name, [])
        if entries:
            cvss = entries[0].get("cvssData", {})
            value = cvss.get("baseScore")
            if isinstance(value, (int, float)):
                return float(value)
    return None


def normalize_nvd_item(item, collected_at):
    cve = item["cve"]
    cve_id = cve["id"]
    descriptions = cve.get("descriptions", [])
    description = next((entry["value"] for entry in descriptions if entry.get("lang") == "en"), "")

    metrics = cve.get("metrics", {})
    cvss = best_cvss(metrics)
    severity = "unknown"
    for metric_name in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(metric_name, [])
        if entries:
            candidate = entries[0].get("baseSeverity") or entries[0].get("cvssData", {}).get("baseSeverity")
            if candidate:
                severity = str(candidate).lower()
            break

    affected_products = []
    affected_versions = []
    for configuration in cve.get("configurations", []):
        stack = list(configuration.get("nodes", []))
        while stack:
            node = stack.pop()
            stack.extend(node.get("children", []))
            for match in node.get("cpeMatch", []):
                criteria = match.get("criteria")
                if criteria and criteria not in affected_products:
                    affected_products.append(criteria)
                if criteria:
                    parts = criteria.split(":")
                    version = parts[5] if len(parts) > 5 else ""
                    entry = {"product": criteria, "vulnerable": match.get("vulnerable") is not False}
                    if version and version not in {"*", "-"}:
                        entry["version"] = version
                    for source, target in (
                        ("versionStartIncluding", "start_including"),
                        ("versionStartExcluding", "start_excluding"),
                        ("versionEndIncluding", "end_including"),
                        ("versionEndExcluding", "end_excluding"),
                    ):
                        if isinstance(match.get(source), str) and match[source]:
                            entry[target] = match[source]
                    if entry not in affected_versions:
                        affected_versions.append(entry)

    references = []
    for reference in cve.get("references", []):
        url = reference.get("url")
        if url and url not in references:
            references.append(url)

    data = {
        "title": cve_id,
        "description": description,
        "status": "known",
        "severity": severity if severity in {"none", "low", "medium", "high", "critical", "unknown"} else "unknown",
        "cvss": cvss,
        "affected_products": affected_products,
        "affected_versions": affected_versions,
        "affected_versions_checked_for_updated_at": cve["lastModified"],
        "references": references,
    }

    return {
        "schema_version": "1.0",
        "record_id": cve_id,
        "record_type": "vulnerability",
        "source_ids": ["nvd"],
        "published_at": cve["published"],
        "updated_at": cve["lastModified"],
        "collected_at": collected_at,
        "content_hash": hashlib.sha256(canonical_json(data)).hexdigest(),
        "data": data,
    }


def main():
    parser = argparse.ArgumentParser(description="Fetch and normalize NVD CVE records")
    parser.add_argument("--cve-id")
    parser.add_argument("--last-mod-start")
    parser.add_argument("--last-mod-end")
    parser.add_argument("--collected-at", required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--sleep-seconds", type=float, default=6.0)
    args = parser.parse_args()

    if not args.cve_id and not (args.last_mod_start and args.last_mod_end):
        parser.error("provide --cve-id or both --last-mod-start and --last-mod-end")

    params = {"startIndex": 0}
    if args.cve_id:
        params["cveId"] = args.cve_id
    if args.last_mod_start:
        params["lastModStartDate"] = args.last_mod_start
        params["lastModEndDate"] = args.last_mod_end

    api_key = os.environ.get("NVD_API_KEY")
    connector = NvdConnector(api_key=api_key, timeout=args.timeout, sleep_seconds=args.sleep_seconds)
    items = connector.fetch_all(params)

    records = [normalize_nvd_item(item, args.collected_at) for item in items]
    output = {"notice": NVD_NOTICE, "records": records}

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(output, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Wrote {len(records)} normalized record(s) to {args.output}")
    else:
        json.dump(output, sys.stdout, indent=2, ensure_ascii=False)
        sys.stdout.write("\n")


if __name__ == "__main__":
    main()
