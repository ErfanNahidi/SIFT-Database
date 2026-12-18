# SIFT Public Intelligence Database

A public, versioned distribution format for SIFT intelligence.

This repository boundary must contain only redistributable intelligence. It must not contain user accounts, watchlists, credentials, private source connectors or personal notification state.

## MVP contents

- JSON schemas for intelligence envelopes and vulnerability records
- Synthetic test fixtures only; no production CVE data
- Deterministic snapshot and delta generation
- SHA-256 manifest checksums
- Schema and fixture validation

## Use

```bash
python3 scripts/validate_dataset.py
python3 scripts/build_dataset.py --dataset-version 1
python3 scripts/nvd_connector.py --cve-id CVE-2026-0001 --collected-at 2026-12-18T00:00:00Z
python3 -m unittest discover -s tests -v
```

Set `NVD_API_KEY` only in the connector environment. Never place API keys in files or public repositories.

The NVD connector uses CVE API 2.0, paginated requests, retry/backoff and six-second request spacing. The public notice and source attribution must remain in outputs:

`This product uses data from the NVD API but is not endorsed or certified by the NVD.`

Generated files are written to `snapshots/`, `deltas/` and `manifests/`.

## Synthetic data policy

Records under `data/` are test fixtures. Synthetic identifiers use `SIFT-TEST-*` and must never be presented as real advisories or CVE records.
# SIFT-Intelligence-Database
