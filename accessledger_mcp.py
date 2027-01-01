#!/usr/bin/env python3
"""accessledger-mcp: Zero-dependency read-only stdio MCP server for accessledger-cli.

Python 3.10+ standard library only. Speaks JSON-RPC 2.0 (newline-delimited) over
stdin/stdout per the Model Context Protocol stdio transport spec. All diagnostics
go strictly to stderr so stdout stays clean JSON-RPC frames.

Disclaimer: Operational evidence-preparation utility mapped to SOC 2
(CC6.1/CC6.2/CC6.3) and ISO/IEC 27001:2022 (A.5.15/A.5.18). Does NOT constitute
attestation, auditor sign-off, certification, or legal advice.
"""

from __future__ import annotations

import contextlib
import io
import json
import sys
from pathlib import Path
from typing import Any

import accessledger_extract as cli

SERVER_NAME = "accessledger-mcp"
SERVER_VERSION = "0.3.0"
DEFAULT_PROTOCOL_VERSION = "2024-11-05"

TOOLS: list[dict[str, Any]] = [
    {
        "name": "extract_access_review_bundle",
        "description": (
            "Generate a deterministic, read-only user access review CSV bundle "
            "(manifest.json + SHA256SUMS.txt) and verify its checksums immediately. "
            "Defaults to offline synthetic @example.com dry-run fixtures."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "out_dir": {
                    "type": "string",
                    "description": "Target directory for the bundle (relative or temp path; no '..' traversal).",
                },
                "mode": {
                    "type": "string",
                    "enum": ["dry-run", "live"],
                    "default": "dry-run",
                    "description": "Use 'dry-run' for offline synthetic fixtures or 'live' for read-only gh/aws CLI calls.",
                },
                "phase": {
                    "type": "string",
                    "enum": ["pre", "post"],
                    "default": "pre",
                    "description": "Fixture phase for dry-run mode ('pre' or 'post' revocation).",
                },
                "github_org": {
                    "type": "string",
                    "description": "GitHub organization slug for live read-only extraction (required if mode='live' without aws_iam_live).",
                },
                "aws_iam_live": {
                    "type": "boolean",
                    "default": False,
                    "description": "Set true in live mode to pull read-only AWS IAM Credential Report metadata.",
                },
            },
            "required": ["out_dir"],
            "additionalProperties": False,
        },
    },
    {
        "name": "verify_bundle_checksums",
        "description": (
            "Verify every SHA-256 entry in SHA256SUMS.txt inside an access review bundle directory. "
            "Rejects missing, tampered, duplicate, symlinked, path-traversal, or unexpected extra files."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "bundle_dir": {
                    "type": "string",
                    "description": "Directory containing SHA256SUMS.txt.",
                },
                "allow_extra": {
                    "type": "boolean",
                    "default": False,
                    "description": "If true, do not fail when unlisted files exist in bundle_dir.",
                },
            },
            "required": ["bundle_dir"],
            "additionalProperties": False,
        },
    },
    {
        "name": "list_control_mappings",
        "description": (
            "Return SOC 2 (CC6.1-CC6.3) and ISO/IEC 27001:2022 (A.5.15/A.5.18) control mappings, "
            "normalized CSV schema fields, and non-attestation disclaimer."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
]


def _safe_dir_path(raw: str) -> Path:
    text = raw.strip()
    if not text:
        raise cli.ExtractorError("Directory path must not be empty.")
    if "\x00" in text:
        raise cli.ExtractorError("Directory path contains null byte.")
    parts = text.replace("\\", "/").split("/")
    if ".." in parts:
        raise cli.ExtractorError("Path traversal ('..') is not permitted.")
    return Path(text).resolve()


def _text_result(payload: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, indent=2, sort_keys=True)}],
        "isError": is_error,
    }


def handle_tool_call(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name == "list_control_mappings":
        return _text_result(
            {
                "tool": SERVER_NAME,
                "version": SERVER_VERSION,
                "controls": cli.CONTROLS,
                "normalized_csv_fields": list(cli.NORMALIZED_FIELDS),
                "hr_csv_fields": list(cli.HR_FIELDS),
                "disclaimer": cli.DISCLAIMER,
                "browser_app": "https://accessledger.cojenapps.workers.dev",
            }
        )

    if name == "extract_access_review_bundle":
        out_raw = arguments.get("out_dir")
        if not isinstance(out_raw, str):
            return _text_result({"ok": False, "error": "out_dir must be a string"}, is_error=True)
        mode = arguments.get("mode", "dry-run")
        phase = arguments.get("phase", "pre")
        github_org = arguments.get("github_org")
        aws_iam_live = bool(arguments.get("aws_iam_live", False))

        if mode not in ("dry-run", "live"):
            return _text_result({"ok": False, "error": f"Invalid mode: {mode!r}"}, is_error=True)
        if phase not in ("pre", "post"):
            return _text_result({"ok": False, "error": f"Invalid phase: {phase!r}"}, is_error=True)

        try:
            out_dir = _safe_dir_path(out_raw)
        except cli.ExtractorError as exc:
            return _text_result({"ok": False, "error": str(exc)}, is_error=True)

        argv = ["bundle", "--out", str(out_dir)]
        if mode == "dry-run":
            argv.extend(["--dry-run", "--phase", phase])
        else:
            if github_org is not None:
                if not isinstance(github_org, str) or not cli.GITHUB_ORG_RE.match(github_org.strip()):
                    return _text_result(
                        {"ok": False, "error": f"Invalid github_org: {github_org!r}"},
                        is_error=True,
                    )
                argv.extend(["--github-org", github_org.strip()])
            if aws_iam_live:
                argv.append("--aws-iam-live")
            if not github_org and not aws_iam_live:
                return _text_result(
                    {"ok": False, "error": "In live mode, provide github_org and/or aws_iam_live=true."},
                    is_error=True,
                )

        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
            rc = cli.main(argv)
        if rc != 0:
            return _text_result(
                {"ok": False, "error": stderr_buf.getvalue().strip() or f"bundle exited {rc}"},
                is_error=True,
            )

        ver_out = io.StringIO()
        ver_err = io.StringIO()
        with contextlib.redirect_stdout(ver_out), contextlib.redirect_stderr(ver_err):
            vrc = cli.main(["verify", "--dir", str(out_dir)])
        manifest_path = out_dir / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.is_file() else {}
        return _text_result(
            {
                "ok": vrc == 0,
                "out_dir": str(out_dir),
                "mode": mode,
                "phase": phase if mode == "dry-run" else "live",
                "verified": vrc == 0,
                "totals": manifest.get("totals", {}),
                "controls": manifest.get("controls", cli.CONTROLS),
                "verify_output": ver_out.getvalue().strip().splitlines(),
                "verify_errors": ver_err.getvalue().strip().splitlines() if vrc != 0 else [],
            },
            is_error=vrc != 0,
        )

    if name == "verify_bundle_checksums":
        dir_raw = arguments.get("bundle_dir")
        if not isinstance(dir_raw, str):
            return _text_result({"ok": False, "error": "bundle_dir must be a string"}, is_error=True)
        allow_extra = bool(arguments.get("allow_extra", False))
        try:
            target = _safe_dir_path(dir_raw)
        except cli.ExtractorError as exc:
            return _text_result({"ok": False, "error": str(exc)}, is_error=True)

        argv = ["verify", "--dir", str(target)]
        if allow_extra:
            argv.append("--allow-extra")
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            rc = cli.main(argv)
        ok_lines = [ln for ln in out_buf.getvalue().splitlines() if ln.startswith("OK ")]
        return _text_result(
            {
                "ok": rc == 0,
                "bundle_dir": str(target),
                "verified_files": len(ok_lines),
                "files": [ln[3:] for ln in ok_lines],
                "errors": err_buf.getvalue().strip().splitlines() if rc != 0 else [],
            },
            is_error=rc != 0,
        )

    raise KeyError(f"Unknown tool: {name}")


def handle_request(msg: dict[str, Any]) -> dict[str, Any] | None:
    msg_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

    # Notifications (no id) never get a JSON-RPC response.
    if msg_id is None:
        return None

    if method == "initialize":
        req_proto = params.get("protocolVersion")
        proto = req_proto if isinstance(req_proto, str) and req_proto else DEFAULT_PROTOCOL_VERSION
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": proto,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        name = params.get("name")
        arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        if not isinstance(name, str) or not name:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32602, "message": "Missing tool name"},
            }
        try:
            result = handle_tool_call(name, arguments)
            return {"jsonrpc": "2.0", "id": msg_id, "result": result}
        except KeyError as exc:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32602, "message": str(exc)},
            }

    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio(in_stream: io.TextIOBase | None = None, out_stream: io.TextIOBase | None = None) -> int:
    src = in_stream if in_stream is not None else sys.stdin
    dst = out_stream if out_stream is not None else sys.stdout
    for raw_line in src:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            dst.write(json.dumps(err) + "\n")
            dst.flush()
            continue
        if not isinstance(msg, dict):
            continue
        resp = handle_request(msg)
        if resp is not None:
            dst.write(json.dumps(resp) + "\n")
            dst.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(serve_stdio())
