# accessledger-cli

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)
![Dependencies: Zero](https://img.shields.io/badge/dependencies-stdlib--only-047857.svg)
[![NoLogin Verified](https://nologin.tools/badges/flat.svg)](https://nologin.tools/tool/accessledger-cojenapps-workers-dev "Verified by NoLoginTools.org")
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-gavin1995hitchen-eng-accessledger-cli-55543426/badge.svg)](https://www.tensorblock.co/mcp/servers/github-gavin1995hitchen-eng-accessledger-cli-55543426)
[![gavin1995hitchen-eng/accessledger-cli MCP server](https://glama.ai/mcp/servers/gavin1995hitchen-eng/accessledger-cli/badges/score.svg)](https://glama.ai/mcp/servers/gavin1995hitchen-eng/accessledger-cli)


[![Watch 33s AccessLedger Walkthrough](https://accessledger.cojenapps.workers.dev/media/accessledger-poster.png)](https://accessledger.cojenapps.workers.dev/#product-demo-video)

*33s walkthrough embedded on [accessledger.cojenapps.workers.dev](https://accessledger.cojenapps.workers.dev/#product-demo-video) · Listed in [`abordage/awesome-mcp`](https://github.com/abordage/awesome-mcp) (PR #620) & [`TensorBlock/awesome-mcp-servers`](https://tensorblock.co/mcp/servers/github-gavin1995hitchen-eng-accessledger-cli-55543426) (PR #14522) · Published on [Open Project Directory (`93.25/100`)](https://unaveragetech.github.io/open-project-directory/project/accessledger/) · Verified **Catalog Signals: A · 87/100 Security & Sandbox · 85/100 Product Power** on [nologin.tools](https://nologin.tools/tool/accessledger-cojenapps-workers-dev).*

Zero-dependency, read-only Python 3.10+ CLI extractor pack for **SOC 2 (`CC6.1`, `CC6.2`, `CC6.3`)** and **ISO/IEC 27001:2022 (`A.5.15`, `A.5.18`)** quarterly user access reviews.

Normalizes user exports from **GitHub**, **AWS IAM**, **Google Workspace**, and **Slack** into a single deterministic schema with a `manifest.json` and GNU `sha256sum -c` compatible `SHA256SUMS.txt`.

## Security & Read-Only Guarantee

- **Zero pip dependencies:** Uses Python 3.10+ standard library only (`csv`, `json`, `hashlib`, `subprocess`, `argparse`, `base64`). Inspect the entire extractor in one file: [`accessledger_extract.py`](accessledger_extract.py).
- **Zero secrets handled or stored:** Delegates live authentication strictly to your existing local `gh` and `aws` CLI sessions. Never reads, prints, or writes API tokens, passwords, or AWS secret keys.
- **Strictly read-only:** Only calls read/report endpoints (`gh api` GET requests; `aws iam generate-credential-report` and `aws iam get-credential-report`). Never modifies IAM users, org membership, or workspace settings.
- **Zero outbound telemetry:** Runs completely offline for CSV normalization, `--dry-run`, `bundle`, and `verify`.

## Quick Start (Dry-Run in < 1 Second)

No credentials or cloud accounts required. Uses synthetic Q1 2027 `@example.com` fixtures included in [`fixtures/`](fixtures/):

```bash
# Export a complete normalized bundle with SHA256SUMS.txt and manifest.json
python3 accessledger_extract.py bundle --dry-run --out ./bundle-q1-2027

# Verify file integrity (exits non-zero if any file is missing, modified, or added)
python3 accessledger_extract.py verify --dir ./bundle-q1-2027

# Also compatible with standard GNU coreutils
cd ./bundle-q1-2027 && sha256sum -c SHA256SUMS.txt

# Export post-revocation synthetic fixtures for Before/After closure testing
python3 accessledger_extract.py bundle --dry-run --phase post --out ./bundle-q1-2027-after
```

## Use as a GitHub Action

Run a read-only access review snapshot and verify its `SHA256SUMS.txt` on a quarterly schedule (requires zero extra pip installs):

```yaml
name: Quarterly Access Review Snapshot
on:
  workflow_dispatch:
  schedule:
    - cron: '0 9 1 1,4,7,10 *' # First day of each quarter

jobs:
  snapshot:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - name: Extract read-only evidence bundle
        uses: gavin1995hitchen-eng/accessledger-cli@v0.2.0
        with:
          mode: 'live'
          github-org: 'your-org'
          include-aws: 'false'
          out-dir: './accessledger-bundle'
      # Test offline with synthetic @example.com data using mode: 'dry-run' (default)
```

## Use as an MCP Server (Claude / Cursor / Antigravity)

Run the zero-dependency, read-only stdio MCP server (`accessledger_mcp.py`, Python 3.10+ stdlib only):

```json
{
  "mcpServers": {
    "accessledger": {
      "command": "python3",
      "args": ["/path/to/accessledger-cli/accessledger_mcp.py"]
    }
  }
}
```

Tools exposed (strictly read-only):
- `extract_access_review_bundle` — generates normalized CSVs + `manifest.json` + `SHA256SUMS.txt` and verifies hashes immediately. Supports offline `dry-run` synthetic fixtures across GitHub, AWS IAM, Google Workspace, and Slack, or `live` extraction via `github_org` and `aws_iam_live`. *(Google Workspace and Slack CSV normalization is handled by the companion `accessledger_extract.py` CLI.)*
- `verify_bundle_checksums` — detects missing, tampered, duplicate, symlinked, or unlisted files in a bundle directory.
- `list_control_mappings` — returns SOC 2 (`CC6.1`–`CC6.3`), ISO/IEC 27001:2022 (`A.5.15`/`A.5.18`), normalized schema fields, and non-attestation disclaimer.

### Try & Inspect on Glama

Browse the full tool schema, inspect quality scores, and test `accessledger-cli` online using [MCP Inspector](https://glama.ai/mcp/inspector) on the [Glama MCP Server listing](https://glama.ai/mcp/servers/gavin1995hitchen-eng/accessledger-cli).

Companion browser reconciliation engine (0 bytes uploaded, free up to 15 users / 2 systems; 50% off Startup license with code `Q1FOUNDER` → US$39.50 once): [https://accessledger.cojenapps.workers.dev](https://accessledger.cojenapps.workers.dev)

## Subcommands

| Subcommand | Mode | Description |
|---|---|---|
| `github` | `--org <org>` (via `gh api`) / `--input <csv>` / `--dry-run` | Exports org members, admins, outside collaborators, and 2FA-disabled users. |
| `aws-iam` | Live (via `aws iam`) / `--input <csv>` / `--dry-run` | Generates and decodes the AWS IAM Credential Report (metadata only, no secrets). |
| `google-workspace` | `--input <csv>` / `--dry-run` | Normalizes a Google Admin Console user export CSV. |
| `slack` | `--input <csv>` / `--dry-run` | Normalizes a Slack workspace members export CSV. |
| `bundle` | `--dry-run` or live/input flags + `--out <dir>` | Exports normalized CSVs + deterministic `manifest.json` + `SHA256SUMS.txt`. |
| `verify` | `--dir <dir>` | Verifies every hash in `SHA256SUMS.txt`, rejects path traversal, missing, altered, duplicate, or unexpected extra files (`--allow-extra` to ignore extras). |

### Live Read-Only Usage Examples

```bash
# GitHub (requires local `gh auth login` with read:org scope)
python3 accessledger_extract.py github --org your-org --out ./raw/github_members.csv

# AWS IAM (requires read-only iam:GenerateCredentialReport & iam:GetCredentialReport)
python3 accessledger_extract.py aws-iam --out ./raw/aws_iam_credential_report.csv

# Google Workspace & Slack (normalize manually exported Admin CSVs offline)
python3 accessledger_extract.py google-workspace --input ./exports/google_users.csv --out ./raw/google_workspace_users.csv
python3 accessledger_extract.py slack --input ./exports/slack_members.csv --out ./raw/slack_members.csv
```

### Deterministic Bundling

`manifest.json` records `generated_at_utc`, row counts, SHA-256 hashes, byte sizes, and control mappings (`CC6.1`, `CC6.2`, `CC6.3`, `A.5.15`, `A.5.18`). For reproducible bundles:

- In `--dry-run` mode, the timestamp defaults to `2027-01-04T00:00:00Z` unless `--timestamp` or `SOURCE_DATE_EPOCH` is set.
- All CSVs and JSON files use UTF-8 (no BOM) and LF (`\n`) line endings so `SHA256SUMS.txt` matches identically across Linux, macOS, and Windows.
- Live runs default to current UTC time (truncated to seconds) unless overridden via `--timestamp` or `SOURCE_DATE_EPOCH`.

## Normalized CSV Schema

Every subcommand emits the same RFC-4180 CSV header:

```text
system,account_id,email,display_name,role,is_admin,account_type,status,mfa_enabled,last_active_utc,key_age_days,source_notes
```

## Development & Tests

```bash
python3 -m py_compile accessledger_extract.py
uv run --with pytest pytest
uvx ruff check accessledger_extract.py tests/test_extract.py
```

## Free (`accessledger-cli` MIT) vs Paid (`AccessLedger` Web)

| Capability | Free (`accessledger-cli` MIT) | Free Web Tier | Paid (`Startup` / `vCISO`) |
| --- | --- | --- | --- |
| Read-only GitHub, AWS IAM, Google Workspace & Slack extractors | Included (MIT) | Upload CSVs manually | Upload CSVs manually |
| `SHA256SUMS.txt` bundle creator & verifier + MCP server + GitHub Action | Included (MIT) | — | Included |
| Browser reconciliation (5 rules: ghost, orphan, admin, MFA, stale) | **Not included** | Up to **15 users / 2 systems** | **Unlimited** users & systems |
| Per-finding Before/After revocation closure proof | **Not included** | Preview (watermarked ZIP >15u) | **Un-watermarked auditor ZIP** |
| QoQ diff engine (`accessledger-snapshot.json`) | **Not included** | — | **Included** |
| Printable Executive HTML/PDF sign-off report | **Not included** | Watermarked >15u | **Un-watermarked** (`vCISO`: white-label) |
| Unlimited client workspaces & multi-client CLI config | **Not included** | 1 workspace | `vCISO` tier (`US$149` / `US$74.50` w/ `Q1FOUNDER`) |

## Maintained by AccessLedger

Maintained by **AccessLedger** — Zero-Upload SOC 2 & ISO 27001 Quarterly User Access Review Reconciliation & Closure Engine:
- **Commercial Web App (Live, 0 bytes uploaded):** [https://accessledger.cojenapps.workers.dev](https://accessledger.cojenapps.workers.dev) (per-finding remediation closure so role changes never close `MFA_MISSING`, `STALE_ACCESS`, `GHOST_TERMINATED`, or `ORPHAN_EXTERNAL`)
- **Free Access Review CSV Templates (6 providers incl. Microsoft 365 & Okta):** [https://accessledger.cojenapps.workers.dev/guides/free-access-review-csv-templates.html](https://accessledger.cojenapps.workers.dev/guides/free-access-review-csv-templates.html)
- **Microsoft 365 & Okta Quarterly Review Guide:** [https://accessledger.cojenapps.workers.dev/guides/microsoft-365-okta-quarterly-access-review.html](https://accessledger.cojenapps.workers.dev/guides/microsoft-365-okta-quarterly-access-review.html)
- **SOC 2 CC6.2 Terminated Employee & Ghost Account Guide:** [https://accessledger.cojenapps.workers.dev/guides/soc2-cc6-2-terminated-employee-access-review.html](https://accessledger.cojenapps.workers.dev/guides/soc2-cc6-2-terminated-employee-access-review.html)
- **vCISO & MSP Access Reviews Workflow:** [https://accessledger.cojenapps.workers.dev/solutions/vciso-msp-access-reviews.html](https://accessledger.cojenapps.workers.dev/solutions/vciso-msp-access-reviews.html)
- **YouTube Walkthrough & Short:** [3:58 Full Walkthrough](https://youtu.be/VZRz1J-6zA8) · [Terminated Ghost Accounts Short](https://youtube.com/shorts/sWA0nfQBqDY)
- Works seamlessly offline: drop the CSVs produced by this MIT CLI into AccessLedger to run HR roster cross-matching, QoQ diffs, review sign-off, Before/After revocation closure proof, and tamper-evident auditor ZIP exports inside your browser (0 bytes uploaded).
- *Demo video narration uses `DataCraftsmanAustralia/piper-en_AU-librivox-medium` (CC BY 4.0; includes voice data by Jenny (Dioco)).*

## Non-Attestation & Non-Legal-Advice Disclaimer

`accessledger-cli` is an operational data-extraction, normalization, and integrity-hashing utility mapped to SOC 2 (`CC6.1`, `CC6.2`, `CC6.3`) and ISO/IEC 27001:2022 (`A.5.15`, `A.5.18`). It does **not** constitute a SOC 2 or ISO 27001 attestation, auditor sign-off, security certification, or legal advice. Always confirm evidence scope and sampling requirements directly with your independent auditor or qualified counsel.

## License

[MIT](LICENSE) — Copyright (c) 2026 AccessLedger Contributors.
