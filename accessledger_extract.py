#!/usr/bin/env python3
"""accessledger-cli: Zero-dependency, read-only user access review extractor.

Python 3.10+ standard library only. Never stores credentials, never mutates cloud
resources, and emits deterministic UTF-8 (LF) RFC-4180 CSVs, manifest.json, and
GNU sha256sum-compatible SHA256SUMS.txt.

Disclaimer: Operational evidence-collection utility mapped to SOC 2
(CC6.1/CC6.2/CC6.3) and ISO/IEC 27001:2022 (A.5.15/A.5.18). Does NOT constitute
attestation, auditor sign-off, certification, or legal advice.
"""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

TOOL_NAME = "accessledger-cli"
TOOL_VERSION = "0.2.0"
SCHEMA_VERSION = "1.0.0"
DEFAULT_FIXTURE_TIMESTAMP = "2027-01-04T00:00:00Z"

CONTROLS: dict[str, list[str]] = {
    "soc2": ["CC6.1", "CC6.2", "CC6.3"],
    "iso27001_2022": ["A.5.15", "A.5.18"],
}

DISCLAIMER = (
    "Operational evidence-preparation utility mapped to SOC 2 CC6.1/CC6.2/CC6.3 "
    "and ISO/IEC 27001:2022 A.5.15/A.5.18. Does NOT constitute audit attestation, "
    "certification, or legal advice."
)

NORMALIZED_FIELDS: tuple[str, ...] = (
    "system",
    "account_id",
    "email",
    "display_name",
    "role",
    "is_admin",
    "account_type",
    "status",
    "mfa_enabled",
    "last_active_utc",
    "key_age_days",
    "source_notes",
)

HR_FIELDS: tuple[str, ...] = (
    "employee_id",
    "email",
    "full_name",
    "department",
    "manager_email",
    "employment_status",
    "start_date",
    "termination_date",
)

GITHUB_ORG_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
CHECKSUM_LINE_RE = re.compile(r"^([0-9a-fA-F]{64}) [ *](.+)$")
TRUE_VALUES = {"true", "1", "yes", "y", "enabled", "active", "on"}
FALSE_VALUES = {"false", "0", "no", "n", "disabled", "inactive", "off"}


class ExtractorError(RuntimeError):
    """Domain error with a user-facing message."""


def fixtures_root(phase: str = "pre") -> Path:
    base = Path(__file__).resolve().parent / "fixtures"
    if phase == "post":
        return base / "post_revocation"
    if phase == "pre":
        return base
    raise ExtractorError(f"Unknown fixture phase: {phase}")


def resolve_timestamp(explicit: str | None, *, dry_run: bool) -> str:
    if explicit:
        dt = parse_timestamp(explicit)
        if dt is None:
            raise ExtractorError(f"Invalid --timestamp ISO-8601 value: {explicit}")
        return format_utc(dt)
    epoch_env = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch_env:
        try:
            dt = datetime.fromtimestamp(int(epoch_env.strip()), tz=timezone.utc)
        except ValueError as exc:
            raise ExtractorError(f"Invalid SOURCE_DATE_EPOCH: {epoch_env}") from exc
        return format_utc(dt)
    if dry_run:
        return DEFAULT_FIXTURE_TIMESTAMP
    return format_utc(datetime.now(timezone.utc))


def format_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_timestamp(raw: str | None) -> datetime | None:
    if not raw:
        return None
    text = raw.strip()
    if not text or text.lower() in {"n/a", "no_information", "not_supported", "never", "none"}:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    for candidate in (text, text.replace(" ", "T")):
        try:
            dt = datetime.fromisoformat(candidate)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            continue
    for fmt in ("%Y-%m-%d", "%Y/%m/%d", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def norm_key(header: str) -> str:
    cleaned = re.sub(r"\[[^\]]*\]", "", header.strip().lower())
    cleaned = re.sub(r"[^a-z0-9]+", "_", cleaned)
    return cleaned.strip("_")


def read_csv_rows(path: Path) -> list[dict[str, str]]:
    if not path.is_file():
        raise ExtractorError(f"CSV file not found: {path}")
    raw_text = path.read_text(encoding="utf-8-sig")
    return parse_csv_text(raw_text)


def parse_csv_text(raw_text: str) -> list[dict[str, str]]:
    if not raw_text.strip():
        return []
    # Normalize CRLF/CR to LF before DictReader while preserving embedded LF inside quotes.
    stream = io.StringIO(raw_text, newline="")
    reader = csv.DictReader(stream)
    if not reader.fieldnames:
        return []
    key_map = [norm_key(name or "") for name in reader.fieldnames]
    rows: list[dict[str, str]] = []
    for raw_row in reader:
        if raw_row is None:
            continue
        mapped: dict[str, str] = {}
        has_value = False
        for orig, norm in zip(reader.fieldnames, key_map):
            if not norm:
                continue
            val = raw_row.get(orig)
            text = "" if val is None else str(val).strip()
            if text:
                has_value = True
            mapped[norm] = text
        if has_value:
            rows.append(mapped)
    return rows


def to_bool_str(raw: str | None, default: str = "unknown") -> str:
    if raw is None:
        return default
    low = raw.strip().lower()
    if not low or low in {"n/a", "not_supported", "no_information", "unknown"}:
        return default
    if low in TRUE_VALUES:
        return "true"
    if low in FALSE_VALUES:
        return "false"
    return default


def clean_cell(value: str) -> str:
    # Collapse embedded CR/LF inside non-quoted metadata? Preserve RFC-4180 safely via csv.writer,
    # only normalizing CRLF to LF for cross-platform byte determinism.
    return value.replace("\r\n", "\n").replace("\r", "\n").strip()


def write_csv_rows(path: Path, fieldnames: tuple[str, ...], rows: list[dict[str, Any]]) -> bytes:
    path.parent.mkdir(parents=True, exist_ok=True)
    buf = io.StringIO(newline="")
    writer = csv.DictWriter(
        buf,
        fieldnames=list(fieldnames),
        lineterminator="\n",
        quoting=csv.QUOTE_MINIMAL,
        extrasaction="ignore",
    )
    writer.writeheader()
    for row in rows:
        sanitized = {col: clean_cell(str(row.get(col, ""))) for col in fieldnames}
        writer.writerow(sanitized)
    payload = buf.getvalue().encode("utf-8")
    path.write_bytes(payload)
    return payload


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run_cli(cmd: list[str], *, tool_label: str, timeout: int = 60) -> str:
    exe = shutil.which(cmd[0])
    if exe is None:
        raise ExtractorError(f"Required CLI '{cmd[0]}' not found on PATH ({tool_label}).")
    try:
        proc = subprocess.run(
            [exe, *cmd[1:]],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout,
            check=False,
            shell=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ExtractorError(f"Command timed out after {timeout}s: {' '.join(cmd)}") from exc
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).strip()
        raise ExtractorError(f"{tool_label} command failed ({proc.returncode}): {err}")
    return proc.stdout


def flatten_gh_pages(raw_json: str) -> list[dict[str, Any]]:
    data = json.loads(raw_json)
    if not isinstance(data, list):
        return []
    if data and all(isinstance(item, list) for item in data):
        out: list[dict[str, Any]] = []
        for page in data:
            out.extend(entry for entry in page if isinstance(entry, dict))
        return out
    return [entry for entry in data if isinstance(entry, dict)]


def normalize_github_rows(rows: list[dict[str, str]]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for row in rows:
        login = row.get("login") or row.get("account_id") or row.get("username") or ""
        role = (row.get("role") or "member").lower()
        acct_type = (row.get("account_type") or "member").lower()
        is_admin = "true" if role in {"admin", "owner", "org_admin"} else "false"
        last_dt = parse_timestamp(row.get("last_active_utc") or row.get("last_active"))
        out.append(
            {
                "system": "github",
                "account_id": login,
                "email": (row.get("email") or "").lower(),
                "display_name": row.get("name") or row.get("display_name") or login,
                "role": role,
                "is_admin": is_admin,
                "account_type": acct_type,
                "status": (row.get("status") or "active").lower(),
                "mfa_enabled": to_bool_str(row.get("mfa_enabled") or row.get("2fa_enabled")),
                "last_active_utc": format_utc(last_dt) if last_dt else "",
                "key_age_days": "",
                "source_notes": row.get("source_notes") or "",
            }
        )
    out.sort(key=lambda r: (r["email"], r["account_id"]))
    return out


def fetch_github_live(org: str) -> list[dict[str, str]]:
    if not GITHUB_ORG_RE.match(org):
        raise ExtractorError(f"Invalid GitHub organization name: {org!r}")
    members = flatten_gh_pages(
        run_cli(["gh", "api", "--paginate", "--slurp", f"/orgs/{org}/members"], tool_label="gh api")
    )
    admins = {
        str(u.get("login", "")).lower()
        for u in flatten_gh_pages(
            run_cli(
                ["gh", "api", "--paginate", "--slurp", f"/orgs/{org}/members?role=admin"],
                tool_label="gh api",
            )
        )
    }
    no_2fa = {
        str(u.get("login", "")).lower()
        for u in flatten_gh_pages(
            run_cli(
                ["gh", "api", "--paginate", "--slurp", f"/orgs/{org}/members?filter=2fa_disabled"],
                tool_label="gh api",
            )
        )
    }
    collaborators = flatten_gh_pages(
        run_cli(
            ["gh", "api", "--paginate", "--slurp", f"/orgs/{org}/outside_collaborators"],
            tool_label="gh api",
        )
    )
    raw_rows: list[dict[str, str]] = []
    for member in members:
        login = str(member.get("login", ""))
        low = login.lower()
        raw_rows.append(
            {
                "login": login,
                "email": str(member.get("email") or ""),
                "name": str(member.get("name") or login),
                "role": "admin" if low in admins else "member",
                "account_type": "member",
                "status": "active",
                "mfa_enabled": "false" if low in no_2fa else "true",
                "source_notes": f"github_org={org}",
            }
        )
    for collab in collaborators:
        login = str(collab.get("login", ""))
        raw_rows.append(
            {
                "login": login,
                "email": str(collab.get("email") or ""),
                "name": str(collab.get("name") or login),
                "role": "collaborator",
                "account_type": "outside_collaborator",
                "status": "active",
                "mfa_enabled": "unknown",
                "source_notes": f"github_org={org};outside_collaborator",
            }
        )
    return normalize_github_rows(raw_rows)


def normalize_aws_iam_rows(rows: list[dict[str, str]], as_of: datetime) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for row in rows:
        user = row.get("user") or row.get("account_id") or ""
        is_root = user == "<root_account>"
        email = user.lower() if "@" in user else ""
        pw_enabled = to_bool_str(row.get("password_enabled"), default="false")
        k1_active = to_bool_str(row.get("access_key_1_active"), default="false")
        k2_active = to_bool_str(row.get("access_key_2_active"), default="false")
        mfa_active = to_bool_str(row.get("mfa_active"), default="unknown")

        activity_dates = [
            parse_timestamp(row.get("password_last_used")),
            parse_timestamp(row.get("access_key_1_last_used_date")),
            parse_timestamp(row.get("access_key_2_last_used_date")),
        ]
        valid_activity = [d for d in activity_dates if d is not None]
        last_active = max(valid_activity) if valid_activity else None

        key_ages: list[int] = []
        for active_flag, rot_field in (
            (k1_active, "access_key_1_last_rotated"),
            (k2_active, "access_key_2_last_rotated"),
        ):
            if active_flag == "true":
                rot_dt = parse_timestamp(row.get(rot_field))
                if rot_dt is not None:
                    key_ages.append(max(0, (as_of - rot_dt).days))
        key_age_str = str(max(key_ages)) if key_ages else ""

        acct_type = "root" if is_root else ("service_account" if pw_enabled != "true" and (k1_active == "true" or k2_active == "true") else "member")
        status = "active" if (is_root or pw_enabled == "true" or k1_active == "true" or k2_active == "true") else "inactive"
        notes: list[str] = []
        if is_root:
            notes.append("root_account")
        if k1_active == "true" or k2_active == "true":
            notes.append("active_access_key")
        if not is_root:
            notes.append("admin_status_requires_iam_policy_check")

        out.append(
            {
                "system": "aws_iam",
                "account_id": user,
                "email": email,
                "display_name": user,
                "role": "root" if is_root else acct_type,
                "is_admin": "true" if is_root else "unknown",
                "account_type": acct_type,
                "status": status,
                "mfa_enabled": mfa_active,
                "last_active_utc": format_utc(last_active) if last_active else "",
                "key_age_days": key_age_str,
                "source_notes": ";".join(notes),
            }
        )
    out.sort(key=lambda r: (r["email"], r["account_id"]))
    return out


def fetch_aws_iam_live(as_of: datetime, max_attempts: int = 5) -> list[dict[str, str]]:
    for attempt in range(1, max_attempts + 1):
        gen_out = run_cli(["aws", "iam", "generate-credential-report", "--output", "json"], tool_label="aws iam")
        state = json.loads(gen_out).get("State", "")
        if state == "COMPLETE":
            break
        if attempt == max_attempts:
            raise ExtractorError(f"AWS IAM credential report did not reach COMPLETE (last state: {state}).")
        time.sleep(1.0)
    b64_content = run_cli(
        ["aws", "iam", "get-credential-report", "--query", "Content", "--output", "text"],
        tool_label="aws iam",
    ).strip()
    try:
        csv_text = base64.b64decode(b64_content).decode("utf-8-sig")
    except (ValueError, UnicodeDecodeError) as exc:
        raise ExtractorError(f"Failed to decode AWS IAM credential report: {exc}") from exc
    return normalize_aws_iam_rows(parse_csv_text(csv_text), as_of=as_of)


def normalize_google_workspace_rows(rows: list[dict[str, str]]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for row in rows:
        email = (row.get("email_address") or row.get("email") or "").lower()
        first = row.get("first_name") or ""
        last = row.get("last_name") or ""
        display = row.get("full_name") or row.get("display_name") or " ".join(p for p in (first, last) if p).strip() or email
        raw_status = (row.get("status") or "active").lower()
        status = "suspended" if "suspend" in raw_status or "archiv" in raw_status or "deactiv" in raw_status else "active"
        is_admin = to_bool_str(row.get("admin") or row.get("is_admin"), default="false")
        enrolled = to_bool_str(row.get("2sv_enrolled") or row.get("mfa_enabled"), default="unknown")
        enforced = to_bool_str(row.get("2sv_enforced"), default="unknown")
        mfa_enabled = enrolled if enrolled != "unknown" else enforced
        last_dt = parse_timestamp(row.get("last_sign_in") or row.get("last_active_utc"))
        ou = row.get("org_unit_path") or ""
        notes = f"ou={ou}" if ou else ""
        if enforced == "false" and enrolled == "false":
            notes = f"{notes};2sv_not_enforced".lstrip(";")
        out.append(
            {
                "system": "google_workspace",
                "account_id": email,
                "email": email,
                "display_name": display,
                "role": "admin" if is_admin == "true" else "member",
                "is_admin": is_admin,
                "account_type": "member",
                "status": status,
                "mfa_enabled": mfa_enabled,
                "last_active_utc": format_utc(last_dt) if last_dt else "",
                "key_age_days": "",
                "source_notes": notes,
            }
        )
    out.sort(key=lambda r: (r["email"], r["account_id"]))
    return out


def normalize_slack_rows(rows: list[dict[str, str]]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for row in rows:
        email = (row.get("email") or "").lower()
        uid = row.get("userid") or row.get("user_id") or row.get("username") or email
        display = row.get("fullname") or row.get("full_name") or row.get("displayname") or row.get("display_name") or uid
        raw_role = (row.get("status") or row.get("role") or "member").strip()
        low_role = raw_role.lower()
        if "deactiv" in low_role or "deleted" in low_role:
            status = "deactivated"
        else:
            status = "active"
        is_admin = "true" if ("owner" in low_role or "admin" in low_role) else "false"
        if "bot" in low_role or to_bool_str(row.get("is_bot"), default="false") == "true":
            acct_type = "bot"
        elif "guest" in low_role:
            acct_type = "guest"
        else:
            acct_type = "member"
        mfa = to_bool_str(row.get("has_2fa") or row.get("mfa_enabled"), default="unknown")
        last_dt = parse_timestamp(row.get("last_active_utc") or row.get("latest_active") or row.get("last_active"))
        out.append(
            {
                "system": "slack",
                "account_id": uid,
                "email": email,
                "display_name": display,
                "role": low_role,
                "is_admin": is_admin,
                "account_type": acct_type,
                "status": status,
                "mfa_enabled": mfa,
                "last_active_utc": format_utc(last_dt) if last_dt else "",
                "key_age_days": "",
                "source_notes": row.get("source_notes") or "",
            }
        )
    out.sort(key=lambda r: (r["email"], r["account_id"]))
    return out


def normalize_hr_rows(rows: list[dict[str, str]]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for row in rows:
        out.append(
            {
                "employee_id": row.get("employee_id") or "",
                "email": (row.get("email") or "").lower(),
                "full_name": row.get("full_name") or "",
                "department": row.get("department") or "",
                "manager_email": (row.get("manager_email") or "").lower(),
                "employment_status": (row.get("employment_status") or "").lower(),
                "start_date": row.get("start_date") or "",
                "termination_date": row.get("termination_date") or "",
            }
        )
    out.sort(key=lambda r: (r["email"], r["employee_id"]))
    return out


def extract_github(args: argparse.Namespace) -> list[dict[str, str]]:
    if args.dry_run:
        return normalize_github_rows(read_csv_rows(fixtures_root(args.phase) / "github_members.csv"))
    if args.input:
        return normalize_github_rows(read_csv_rows(Path(args.input)))
    if args.org:
        return fetch_github_live(args.org)
    raise ExtractorError("github requires --dry-run, --input <csv>, or --org <org>.")


def extract_aws_iam(args: argparse.Namespace, as_of: datetime) -> list[dict[str, str]]:
    if args.dry_run:
        return normalize_aws_iam_rows(
            read_csv_rows(fixtures_root(args.phase) / "aws_iam_credential_report.csv"),
            as_of=as_of,
        )
    if args.input:
        return normalize_aws_iam_rows(read_csv_rows(Path(args.input)), as_of=as_of)
    return fetch_aws_iam_live(as_of=as_of)


def extract_google_workspace(args: argparse.Namespace) -> list[dict[str, str]]:
    if args.dry_run:
        return normalize_google_workspace_rows(
            read_csv_rows(fixtures_root(args.phase) / "google_workspace_users.csv")
        )
    if args.input:
        return normalize_google_workspace_rows(read_csv_rows(Path(args.input)))
    raise ExtractorError("google-workspace requires --dry-run or --input <csv>.")


def extract_slack(args: argparse.Namespace) -> list[dict[str, str]]:
    if args.dry_run:
        return normalize_slack_rows(read_csv_rows(fixtures_root(args.phase) / "slack_members.csv"))
    if args.input:
        return normalize_slack_rows(read_csv_rows(Path(args.input)))
    raise ExtractorError("slack requires --dry-run or --input <csv>.")


def emit_single(rows: list[dict[str, str]], out_path: str | None) -> None:
    if out_path:
        data = write_csv_rows(Path(out_path), NORMALIZED_FIELDS, rows)
        print(f"Wrote {len(rows)} rows ({len(data)} bytes) to {out_path}")
        return
    buf = io.StringIO(newline="")
    writer = csv.DictWriter(buf, fieldnames=list(NORMALIZED_FIELDS), lineterminator="\n")
    writer.writeheader()
    for row in rows:
        writer.writerow({col: clean_cell(str(row.get(col, ""))) for col in NORMALIZED_FIELDS})
    sys.stdout.write(buf.getvalue())


def write_checksums(out_dir: Path, rel_paths: list[str]) -> Path:
    lines: list[str] = []
    for rel in sorted(rel_paths):
        digest = sha256_file(out_dir / rel)
        lines.append(f"{digest}  {rel}")
    checksum_path = out_dir / "SHA256SUMS.txt"
    checksum_path.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
    return checksum_path


def cmd_bundle(args: argparse.Namespace) -> int:
    out_dir = Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    generated_at = resolve_timestamp(args.timestamp, dry_run=args.dry_run)
    as_of = parse_timestamp(generated_at)
    assert as_of is not None

    exported: list[tuple[str, str, tuple[str, ...], list[dict[str, str]]]] = []
    if args.dry_run:
        froot = fixtures_root(args.phase)
        hr_path = froot / "hr_roster.csv"
        if not hr_path.is_file():
            hr_path = fixtures_root("pre") / "hr_roster.csv"
        exported.append(("hr_roster", "hr_roster.csv", HR_FIELDS, normalize_hr_rows(read_csv_rows(hr_path))))
        exported.append(
            ("github", "github_members.csv", NORMALIZED_FIELDS, normalize_github_rows(read_csv_rows(froot / "github_members.csv")))
        )
        exported.append(
            (
                "aws_iam",
                "aws_iam_credential_report.csv",
                NORMALIZED_FIELDS,
                normalize_aws_iam_rows(read_csv_rows(froot / "aws_iam_credential_report.csv"), as_of=as_of),
            )
        )
        exported.append(
            (
                "google_workspace",
                "google_workspace_users.csv",
                NORMALIZED_FIELDS,
                normalize_google_workspace_rows(read_csv_rows(froot / "google_workspace_users.csv")),
            )
        )
        exported.append(
            ("slack", "slack_members.csv", NORMALIZED_FIELDS, normalize_slack_rows(read_csv_rows(froot / "slack_members.csv")))
        )
    else:
        if args.hr_input:
            exported.append(
                ("hr_roster", "hr_roster.csv", HR_FIELDS, normalize_hr_rows(read_csv_rows(Path(args.hr_input))))
            )
        if args.github_input:
            exported.append(
                ("github", "github_members.csv", NORMALIZED_FIELDS, normalize_github_rows(read_csv_rows(Path(args.github_input))))
            )
        elif args.github_org:
            exported.append(("github", "github_members.csv", NORMALIZED_FIELDS, fetch_github_live(args.github_org)))
        if args.aws_iam_input:
            exported.append(
                (
                    "aws_iam",
                    "aws_iam_credential_report.csv",
                    NORMALIZED_FIELDS,
                    normalize_aws_iam_rows(read_csv_rows(Path(args.aws_iam_input)), as_of=as_of),
                )
            )
        elif args.aws_iam_live:
            exported.append(
                ("aws_iam", "aws_iam_credential_report.csv", NORMALIZED_FIELDS, fetch_aws_iam_live(as_of=as_of))
            )
        if args.google_input:
            exported.append(
                (
                    "google_workspace",
                    "google_workspace_users.csv",
                    NORMALIZED_FIELDS,
                    normalize_google_workspace_rows(read_csv_rows(Path(args.google_input))),
                )
            )
        if args.slack_input:
            exported.append(
                ("slack", "slack_members.csv", NORMALIZED_FIELDS, normalize_slack_rows(read_csv_rows(Path(args.slack_input))))
            )
        if not exported:
            raise ExtractorError(
                "bundle without --dry-run requires at least one source (--hr-input, --github-org/--github-input, "
                "--aws-iam-live/--aws-iam-input, --google-input, or --slack-input)."
            )

    file_entries: list[dict[str, Any]] = []
    hashed_rel_paths: list[str] = []
    total_records = 0
    for source_system, filename, fields, rows in sorted(exported, key=lambda item: item[1]):
        payload = write_csv_rows(out_dir / filename, fields, rows)
        file_entries.append(
            {
                "path": filename,
                "source_system": source_system,
                "rows": len(rows),
                "bytes": len(payload),
                "sha256": sha256_bytes(payload),
            }
        )
        hashed_rel_paths.append(filename)
        total_records += len(rows)

    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "tool_version": TOOL_VERSION,
        "generated_at_utc": generated_at,
        "dry_run": bool(args.dry_run),
        "phase": args.phase if args.dry_run else "live",
        "controls": CONTROLS,
        "disclaimer": DISCLAIMER,
        "files": file_entries,
        "totals": {
            "files": len(file_entries),
            "records": total_records,
        },
    }
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (out_dir / "manifest.json").write_bytes(manifest_bytes)
    hashed_rel_paths.append("manifest.json")

    write_checksums(out_dir, hashed_rel_paths)
    print(
        f"Bundle written to {out_dir} ({len(file_entries)} CSVs, {total_records} records, "
        f"manifest.json + SHA256SUMS.txt, generated_at={generated_at})"
    )
    return 0


def is_safe_relative_path(rel_text: str) -> bool:
    if not rel_text or rel_text.startswith(("/", "\\")):
        return False
    if "\\" in rel_text:
        return False
    if re.match(r"^[A-Za-z]:", rel_text):
        return False
    parts = rel_text.split("/")
    return not any(part in {"", ".", ".."} for part in parts)


def cmd_verify(args: argparse.Namespace) -> int:
    target_dir = Path(args.dir).resolve()
    checksum_path = target_dir / "SHA256SUMS.txt"
    if not target_dir.is_dir():
        print(f"FAIL: directory not found: {target_dir}", file=sys.stderr)
        return 1
    if not checksum_path.is_file():
        print(f"FAIL: missing SHA256SUMS.txt in {target_dir}", file=sys.stderr)
        return 1

    raw_lines = checksum_path.read_text(encoding="utf-8").splitlines()
    entries: list[tuple[str, str]] = []
    seen: set[str] = set()
    errors: list[str] = []
    for idx, line in enumerate(raw_lines, start=1):
        if not line.strip():
            continue
        match = CHECKSUM_LINE_RE.match(line)
        if not match:
            errors.append(f"Line {idx}: malformed checksum entry: {line!r}")
            continue
        expected_hash = match.group(1).lower()
        rel_path = match.group(2)
        if not is_safe_relative_path(rel_path):
            errors.append(f"Line {idx}: unsafe relative path rejected: {rel_path!r}")
            continue
        if rel_path in seen:
            errors.append(f"Line {idx}: duplicate entry: {rel_path}")
            continue
        seen.add(rel_path)
        entries.append((expected_hash, rel_path))

    if not entries and not errors:
        errors.append("SHA256SUMS.txt contains no checksum entries.")

    ok_count = 0
    for expected_hash, rel_path in entries:
        candidate = target_dir / rel_path
        if candidate.is_symlink():
            errors.append(f"FAIL {rel_path}: symlink rejected")
            continue
        try:
            resolved = candidate.resolve(strict=True)
            resolved.relative_to(target_dir)
        except (FileNotFoundError, ValueError):
            errors.append(f"MISSING {rel_path}")
            continue
        if not resolved.is_file():
            errors.append(f"NOT_A_FILE {rel_path}")
            continue
        actual_hash = sha256_file(resolved)
        if actual_hash != expected_hash:
            errors.append(f"TAMPERED {rel_path}: expected {expected_hash}, got {actual_hash}")
            continue
        print(f"OK {rel_path}")
        ok_count += 1

    if not args.allow_extra:
        actual_files: set[str] = set()
        for item in target_dir.rglob("*"):
            if item.is_file():
                rel = item.relative_to(target_dir).as_posix()
                if rel != "SHA256SUMS.txt":
                    actual_files.add(rel)
        for extra in sorted(actual_files - seen):
            errors.append(f"UNEXPECTED {extra}: file present on disk but not listed in SHA256SUMS.txt")

    if errors:
        for err in errors:
            print(err, file=sys.stderr)
        print(f"VERIFY FAILED: {len(errors)} error(s), {ok_count} file(s) OK.", file=sys.stderr)
        return 1

    print(f"VERIFY PASSED: {ok_count} file(s) verified cleanly.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description="Zero-dependency read-only SOC 2 & ISO 27001 access-review CSV extractor and bundle verifier.",
    )
    parser.add_argument("--version", action="version", version=f"{TOOL_NAME} {TOOL_VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_gh = sub.add_parser("github", help="Export GitHub org members & outside collaborators (read-only).")
    p_gh.add_argument("--org", help="GitHub organization slug (uses local `gh api`).")
    p_gh.add_argument("--input", help="Existing GitHub members CSV to normalize offline.")
    p_gh.add_argument("--dry-run", action="store_true", help="Read synthetic @example.com fixtures.")
    p_gh.add_argument("--phase", choices=("pre", "post"), default="pre", help="Fixture phase for --dry-run.")
    p_gh.add_argument("--out", help="Output CSV path (defaults to stdout).")

    p_aws = sub.add_parser("aws-iam", help="Export AWS IAM credential report metadata (read-only).")
    p_aws.add_argument("--input", help="Existing AWS IAM credential report CSV to normalize offline.")
    p_aws.add_argument("--dry-run", action="store_true", help="Read synthetic @example.com fixtures.")
    p_aws.add_argument("--phase", choices=("pre", "post"), default="pre", help="Fixture phase for --dry-run.")
    p_aws.add_argument("--timestamp", help="Reference UTC ISO-8601 timestamp for key age calculation.")
    p_aws.add_argument("--out", help="Output CSV path (defaults to stdout).")

    p_gw = sub.add_parser("google-workspace", help="Normalize Google Admin Console user export CSV.")
    p_gw.add_argument("--input", help="Google Admin user export CSV path.")
    p_gw.add_argument("--dry-run", action="store_true", help="Read synthetic @example.com fixtures.")
    p_gw.add_argument("--phase", choices=("pre", "post"), default="pre", help="Fixture phase for --dry-run.")
    p_gw.add_argument("--out", help="Output CSV path (defaults to stdout).")

    p_sl = sub.add_parser("slack", help="Normalize Slack workspace members export CSV.")
    p_sl.add_argument("--input", help="Slack members export CSV path.")
    p_sl.add_argument("--dry-run", action="store_true", help="Read synthetic @example.com fixtures.")
    p_sl.add_argument("--phase", choices=("pre", "post"), default="pre", help="Fixture phase for --dry-run.")
    p_sl.add_argument("--out", help="Output CSV path (defaults to stdout).")

    p_bd = sub.add_parser("bundle", help="Export normalized CSV bundle + manifest.json + SHA256SUMS.txt.")
    p_bd.add_argument("--out", required=True, help="Output directory for bundle files.")
    p_bd.add_argument("--dry-run", action="store_true", help="Use synthetic @example.com fixtures.")
    p_bd.add_argument("--phase", choices=("pre", "post"), default="pre", help="Fixture phase for --dry-run.")
    p_bd.add_argument("--timestamp", help="Deterministic ISO-8601 UTC timestamp override.")
    p_bd.add_argument("--hr-input", help="HR roster CSV path.")
    p_bd.add_argument("--github-org", help="GitHub organization slug for live read-only extraction.")
    p_bd.add_argument("--github-input", help="GitHub members CSV path.")
    p_bd.add_argument("--aws-iam-live", action="store_true", help="Run live read-only AWS IAM credential report.")
    p_bd.add_argument("--aws-iam-input", help="AWS IAM credential report CSV path.")
    p_bd.add_argument("--google-input", help="Google Admin user export CSV path.")
    p_bd.add_argument("--slack-input", help="Slack members export CSV path.")

    p_vf = sub.add_parser("verify", help="Verify SHA256SUMS.txt integrity in a bundle directory.")
    p_vf.add_argument("--dir", default=".", help="Bundle directory containing SHA256SUMS.txt.")
    p_vf.add_argument("--allow-extra", action="store_true", help="Do not fail on unlisted extra files.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "github":
            emit_single(extract_github(args), args.out)
            return 0
        if args.command == "aws-iam":
            ts = resolve_timestamp(args.timestamp, dry_run=args.dry_run)
            as_of = parse_timestamp(ts)
            assert as_of is not None
            emit_single(extract_aws_iam(args, as_of=as_of), args.out)
            return 0
        if args.command == "google-workspace":
            emit_single(extract_google_workspace(args), args.out)
            return 0
        if args.command == "slack":
            emit_single(extract_slack(args), args.out)
            return 0
        if args.command == "bundle":
            return cmd_bundle(args)
        if args.command == "verify":
            return cmd_verify(args)
        raise ExtractorError(f"Unsupported command: {args.command}")
    except ExtractorError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
