import io
import json
import sys
import unittest
import urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from nvd_connector import NvdConnector, normalize_nvd_item


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()


class NvdConnectorTests(unittest.TestCase):
    def test_normalize_nvd_item(self):
        item = {
            "cve": {
                "id": "CVE-TEST-0001",
                "published": "2026-01-01T00:00:00.000",
                "lastModified": "2026-01-02T00:00:00.000",
                "descriptions": [{"lang": "en", "value": "Synthetic NVD-shaped fixture."}],
                "metrics": {
                    "cvssMetricV31": [{"cvssData": {"baseScore": 9.8}, "baseSeverity": "CRITICAL"}]
                },
                "configurations": [{"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:a:test:fixture:*:*:*:*:*:*:*:*"}]}]}],
                "references": [{"url": "https://example.invalid/advisory"}],
            }
        }

        record = normalize_nvd_item(item, "2026-12-18T00:00:00Z")
        self.assertEqual(record["record_id"], "CVE-TEST-0001")
        self.assertEqual(record["source_ids"], ["nvd"])
        self.assertEqual(record["data"]["severity"], "critical")
        self.assertEqual(record["data"]["cvss"], 9.8)
        self.assertEqual(len(record["content_hash"]), 64)

    def test_retries_http_503(self):
        calls = []

        def opener(request, timeout):
            calls.append(request.full_url)
            if len(calls) == 1:
                raise urllib.error.HTTPError(request.full_url, 503, "retry", {}, None)
            return FakeResponse(json.dumps({"vulnerabilities": [], "totalResults": 0}).encode())

        connector = NvdConnector(sleep_seconds=0, opener=opener)
        payload = connector.fetch({"cveId": "CVE-TEST-0001"})
        self.assertEqual(payload["totalResults"], 0)
        self.assertEqual(len(calls), 2)

    def test_fetch_all_pages_until_total(self):
        calls = []

        def opener(request, timeout):
            calls.append(request.full_url)
            if "startIndex=0" in request.full_url:
                payload = {"startIndex": 0, "resultsPerPage": 1, "totalResults": 2, "vulnerabilities": [{"page": 1}]}
            else:
                payload = {"startIndex": 1, "resultsPerPage": 1, "totalResults": 2, "vulnerabilities": [{"page": 2}]}
            return FakeResponse(json.dumps(payload).encode())

        connector = NvdConnector(sleep_seconds=0, opener=opener)
        items = connector.fetch_all({"startIndex": 0})
        self.assertEqual(items, [{"page": 1}, {"page": 2}])
        self.assertEqual(len(calls), 2)


if __name__ == "__main__":
    unittest.main()
