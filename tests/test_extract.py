"""Tests for accessledger_extract.py (stdlib-only CLI extractor pack)."""

from __future__ import annotations

import csv
import json
import re
import sys
from pathlib import Path
from unittest import mock

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import accessledger_extract as cli


def read_out_csv(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


@pytest.mark.parametrize(
    ("subcmd", "expected_system", "min_rows"),
    [
        ("github", "github", 6),
        ("aws-iam", "aws_iam", 6),
        ("google-workspace", "google_workspace", 10),
        ("slack", "slack", 10),
    ],
)
def test_dry_run_subcommands_pre_and_post(tmp_path: Path, subcmd: str, expected_system: str, min_rows: int) -> None:
    for phase in ("pre", "post"):
        out_csv = tmp_path / f"{subcmd}-{phase}.csv"
        rc = cli.main([subcmd, "--dry-run", "--phase", phase, "--out", str(out_csv)])
        assert rc == 0
        rows = read_out_csv(out_csv)
        assert len(rows) >= min_rows
        assert list(rows[0].keys()) == list(cli.NORMALIZED_FIELDS)
        assert all(r["system"] == expected_system for r in rows)


def test_rfc4180_csv_edge_cases_bom_crlf_quotes_newlines(tmp_path: Path) -> None:
    # UTF-8 BOM, CRLF line endings, quoted comma, escaped double quotes, embedded newline, blank line.
    raw = (
        "\ufeffusername,email,status,has-2fa,userid,fullname,displayname,last_active_utc\r\n"
        'jane.doe,Jane.Doe@EXAMPLE.COM,Admin,1,U1,"Doe, ""J""\r\nLead",jane,2027-01-02T00:00:00Z\r\n'
        "\r\n"
        'bob.guest,bob@example.com,Multi-Channel Guest,0,U2,"Guest, Bob",bob,\r\n'
    )
    in_csv = tmp_path / "slack_edge.csv"
    in_csv.write_bytes(raw.encode("utf-8"))
    out_csv = tmp_path / "slack_norm.csv"

    rc = cli.main(["slack", "--input", str(in_csv), "--out", str(out_csv)])
    assert rc == 0
    rows = read_out_csv(out_csv)
    assert len(rows) == 2

    by_email = {r["email"]: r for r in rows}
    jane = by_email["jane.doe@example.com"]
    assert jane["is_admin"] == "true"
    assert jane["mfa_enabled"] == "true"
    assert jane["display_name"] == 'Doe, "J"\nLead'
    assert jane["last_active_utc"] == "2027-01-02T00:00:00Z"

    bob = by_email["bob@example.com"]
    assert bob["account_type"] == "guest"
    assert bob["is_admin"] == "false"
    assert bob["mfa_enabled"] == "false"

    # Normalized output must not carry BOM or CRLF line endings.
    out_bytes = out_csv.read_bytes()
    assert not out_bytes.startswith(b"\xef\xbb\xbf")
    assert b"\r\n" not in out_bytes


def test_deterministic_bundle_hashes_and_control_mapping(tmp_path: Path) -> None:
    dir_a = tmp_path / "bundle_a"
    dir_b = tmp_path / "bundle_b"

    assert cli.main(["bundle", "--dry-run", "--out", str(dir_a)]) == 0
    assert cli.main(["bundle", "--dry-run", "--out", str(dir_b)]) == 0

    files_a = sorted(p.name for p in dir_a.iterdir() if p.is_file())
    files_b = sorted(p.name for p in dir_b.iterdir() if p.is_file())
    assert files_a == files_b
    for name in files_a:
        assert (dir_a / name).read_bytes() == (dir_b / name).read_bytes(), f"Mismatch in {name}"

    manifest = json.loads((dir_a / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["generated_at_utc"] == cli.DEFAULT_FIXTURE_TIMESTAMP
    assert manifest["controls"]["soc2"] == ["CC6.1", "CC6.2", "CC6.3"]
    assert manifest["controls"]["iso27001_2022"] == ["A.5.15", "A.5.18"]
    assert manifest["totals"]["files"] == 5

    total_rows = 0
    for entry in manifest["files"]:
        csv_path = dir_a / entry["path"]
        assert csv_path.is_file()
        assert len(read_out_csv(csv_path)) == entry["rows"]
        total_rows += entry["rows"]
    assert manifest["totals"]["records"] == total_rows

    assert cli.main(["verify", "--dir", str(dir_a)]) == 0


def test_bundle_source_date_epoch_and_timestamp_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1798761600")  # 2027-01-01T00:00:00Z
    out_epoch = tmp_path / "epoch"
    assert cli.main(["bundle", "--dry-run", "--out", str(out_epoch)]) == 0
    m1 = json.loads((out_epoch / "manifest.json").read_text(encoding="utf-8"))
    assert m1["generated_at_utc"] == "2027-01-01T00:00:00Z"

    out_ts = tmp_path / "explicit"
    assert cli.main(["bundle", "--dry-run", "--timestamp", "2027-02-01T12:34:56Z", "--out", str(out_ts)]) == 0
    m2 = json.loads((out_ts / "manifest.json").read_text(encoding="utf-8"))
    assert m2["generated_at_utc"] == "2027-02-01T12:34:56Z"


def test_verify_detects_tamper_missing_extra_and_traversal(tmp_path: Path) -> None:
    bundle_dir = tmp_path / "b"
    assert cli.main(["bundle", "--dry-run", "--out", str(bundle_dir)]) == 0
    assert cli.main(["verify", "--dir", str(bundle_dir)]) == 0

    # Tampered CSV
    gh_csv = bundle_dir / "github_members.csv"
    orig_bytes = gh_csv.read_bytes()
    gh_csv.write_bytes(orig_bytes + b"\n")
    assert cli.main(["verify", "--dir", str(bundle_dir)]) != 0
    gh_csv.write_bytes(orig_bytes)
    assert cli.main(["verify", "--dir", str(bundle_dir)]) == 0

    # Tampered manifest
    man = bundle_dir / "manifest.json"
    orig_man = man.read_bytes()
    man.write_bytes(orig_man.replace(b"CC6.1", b"CC9.9"))
    assert cli.main(["verify", "--dir", str(bundle_dir)]) != 0
    man.write_bytes(orig_man)

    # Unexpected extra file
    extra = bundle_dir / "injected.csv"
    extra.write_text("a,b\n1,2\n", encoding="utf-8")
    assert cli.main(["verify", "--dir", str(bundle_dir)]) != 0
    assert cli.main(["verify", "--dir", str(bundle_dir), "--allow-extra"]) == 0
    extra.unlink()

    # Missing file
    slack = bundle_dir / "slack_members.csv"
    orig_slack = slack.read_bytes()
    slack.unlink()
    assert cli.main(["verify", "--dir", str(bundle_dir)]) != 0
    slack.write_bytes(orig_slack)

    # Path traversal rejected
    sums = bundle_dir / "SHA256SUMS.txt"
    orig_sums = sums.read_text(encoding="utf-8")
    sums.write_text("0" * 64 + "  ../escape.csv\n", encoding="utf-8")
    assert cli.main(["verify", "--dir", str(bundle_dir)]) != 0
    sums.write_text(orig_sums, encoding="utf-8")

    # Missing SHA256SUMS.txt
    sums.unlink()
    assert cli.main(["verify", "--dir", str(bundle_dir)]) != 0


def test_github_live_validation_and_mocked_parse() -> None:
    assert cli.main(["github", "--org", "bad org; rm -rf /"]) != 0

    def fake_run_cli(cmd: list[str], *, tool_label: str, timeout: int = 60) -> str:
        endpoint = cmd[-1]
        if endpoint.endswith("/members"):
            return json.dumps([[{"login": "alice"}, {"login": "bob"}]])
        if "role=admin" in endpoint:
            return json.dumps([[{"login": "alice"}]])
        if "2fa_disabled" in endpoint:
            return json.dumps([[{"login": "bob"}]])
        if "outside_collaborators" in endpoint:
            return json.dumps([[{"login": "ext-dan"}]])
        raise AssertionError(f"Unexpected call: {cmd}")

    with mock.patch.object(cli, "run_cli", side_effect=fake_run_cli):
        rows = cli.fetch_github_live("example-org")
    by_id = {r["account_id"]: r for r in rows}
    assert by_id["alice"]["is_admin"] == "true"
    assert by_id["alice"]["mfa_enabled"] == "true"
    assert by_id["bob"]["is_admin"] == "false"
    assert by_id["bob"]["mfa_enabled"] == "false"
    assert by_id["ext-dan"]["account_type"] == "outside_collaborator"


def test_fixtures_use_only_fictional_emails_and_no_secrets() -> None:
    secret_patterns = [
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
        re.compile(r"ghp_[A-Za-z0-9]{20,}"),
        re.compile(r"AKIA[0-9A-Z]{16}"),
        re.compile(r"sk_live_[A-Za-z0-9]{16,}"),
    ]
    email_re = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

    for path in (ROOT / "accessledger_extract.py", *sorted((ROOT / "fixtures").rglob("*.csv"))):
        text = path.read_text(encoding="utf-8")
        for pat in secret_patterns:
            assert pat.search(text) is None, f"Secret-like token found in {path}"
        if path.suffix == ".csv":
            for match in email_re.findall(text):
                assert match.lower().endswith("@example.com"), f"Non-example email {match} in {path}"
