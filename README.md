# SIFT Public Intelligence Database

A public, versioned distribution format for SIFT intelligence.

This repository boundary must contain only redistributable intelligence. It must not contain user accounts, watchlists, credentials, private source connectors or personal notification state.

## MVP contents

- JSON schemas for intelligence envelopes and vulnerability records
- Redistributable NVD vulnerability records and synthetic test fixtures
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

Mirrored records are stored by publication date to keep the repository navigable:
`data/vulnerabilities/YYYY/MM/DD/CVE-ID.json` (and the same layout under
`data/advisories/` for advisory records). The sync job relocates a record if its
publication date changes; older records remain in the repository indefinitely.

## GitHub archive and Cloudflare mirror

This repository is the permanent CVE archive and distribution source. `.github/workflows/nvd-retention.yml` runs every two hours and copies new or changed records from the Cloudflare Worker into `data/vulnerabilities/`. The Worker checks its 48-hour retention window every two hours and clears CVEs from D1 when due; this workflow only adds or updates GitHub files and never removes older CVEs. Persian translations are merged into the GitHub snapshot so D1 cleanup does not remove older translations. English snapshots are rebuilt when records change; translation-only updates do not alter the English dataset version. The Android app reads the English snapshot and fetches the Persian snapshot only when Persian is selected; normal app syncs do not call Cloudflare.

## Synthetic data policy

Only records with `SIFT-TEST-*` identifiers are synthetic fixtures. They must never be presented as real advisories or CVE records; Android ignores these fixtures.

`.github/CODEOWNERS` assigns source review to `@ErfanNahidi`. Enforce it with GitHub rulesets for `develop` (and `main` if used): require pull requests, code-owner approval, the dataset validation workflow, and signed commits; block force pushes and branch deletion. Restrict release tag creation and updates to trusted maintainers. CODEOWNERS alone does not prevent direct pushes until branch protection is enabled.
# SIFT-Intelligence-Database
