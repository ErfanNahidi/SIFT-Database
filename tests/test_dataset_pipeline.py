import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class DatasetPipelineTests(unittest.TestCase):
    def test_validator_accepts_synthetic_fixture(self):
        result = subprocess.run(
            ["python3", str(ROOT / "scripts" / "validate_dataset.py")],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_validator_rejects_tampered_content_hash(self):
        fixture = {
            "schema_version": "1.0",
            "record_id": "SIFT-TEST-001",
            "record_type": "vulnerability",
            "source_ids": ["synthetic-fixture"],
            "published_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z",
            "collected_at": "2026-01-01T00:00:00Z",
            "content_hash": "a" * 64,
            "data": {"title": "Fixture", "description": "Test fixture"},
        }
        fixture["content_hash"] = "f" * 64
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "data/vulnerabilities").mkdir(parents=True)
            (root / "data/vulnerabilities/test.json").write_text(json.dumps(fixture))
            result = subprocess.run(
                ["python3", str(ROOT / "scripts" / "validate_dataset.py"), "--root", str(root)],
                capture_output=True,
                text=True,
            )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("content_hash", result.stderr)

    def test_builder_generates_snapshot_delta_and_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["cp", "-R", str(ROOT / "data"), str(root / "data")], check=True)
            result = subprocess.run([
                "python3", str(ROOT / "scripts" / "build_dataset.py"),
                "--root", str(root), "--dataset-version", "7",
                "--generated-at", "2026-01-01T00:00:00Z",
            ], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)

            manifest = json.loads((root / "manifests/manifest.json").read_text())
            snapshot = json.loads((root / "snapshots/latest.json").read_text())
            delta = json.loads((root / "deltas/update-7.json").read_text())
            self.assertEqual(manifest["dataset_version"], 7)
            self.assertGreater(len(snapshot["records"]), 1)
            self.assertEqual(delta["operations"][0]["op"], "upsert")

            for item in manifest["files"]:
                file_hash = hashlib.sha256((root / item["path"]).read_bytes()).hexdigest()
                self.assertEqual(file_hash, item["sha256"])


if __name__ == "__main__":
    unittest.main()
