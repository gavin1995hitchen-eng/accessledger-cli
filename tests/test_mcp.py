"""Tests for accessledger_mcp.py (zero-dependency stdio MCP server)."""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import accessledger_mcp as mcp


def _call_rpc(messages: list[dict[str, object]]) -> list[dict[str, object]]:
    stdin = io.StringIO("\n".join(json.dumps(m) for m in messages) + "\n")
    stdout = io.StringIO()
    rc = mcp.serve_stdio(stdin, stdout)
    assert rc == 0
    return [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]


def test_initialize_ping_and_tools_list() -> None:
    resps = _call_rpc(
        [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
        ]
    )
    assert len(resps) == 3  # notification gets no response
    assert resps[0]["result"]["serverInfo"]["name"] == "accessledger-mcp"
    assert resps[0]["result"]["serverInfo"]["version"] == "0.3.0"
    assert resps[1]["result"] == {}
    names = {t["name"] for t in resps[2]["result"]["tools"]}
    assert names == {"extract_access_review_bundle", "verify_bundle_checksums", "list_control_mappings"}


def test_list_control_mappings() -> None:
    resps = _call_rpc(
        [{"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "list_control_mappings", "arguments": {}}}]
    )
    result = resps[0]["result"]
    assert result["isError"] is False
    payload = json.loads(result["content"][0]["text"])
    assert payload["controls"]["soc2"] == ["CC6.1", "CC6.2", "CC6.3"]
    assert payload["controls"]["iso27001_2022"] == ["A.5.15", "A.5.18"]
    assert "attestation" in payload["disclaimer"].lower()


def test_extract_and_verify_bundle_and_tamper(tmp_path: Path) -> None:
    out_dir = tmp_path / "mcp-bundle"
    resps = _call_rpc(
        [
            {
                "jsonrpc": "2.0",
                "id": 20,
                "method": "tools/call",
                "params": {
                    "name": "extract_access_review_bundle",
                    "arguments": {"out_dir": str(out_dir), "mode": "dry-run", "phase": "pre"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 21,
                "method": "tools/call",
                "params": {"name": "verify_bundle_checksums", "arguments": {"bundle_dir": str(out_dir)}},
            },
        ]
    )
    ext = json.loads(resps[0]["result"]["content"][0]["text"])
    assert resps[0]["result"]["isError"] is False
    assert ext["ok"] is True
    assert ext["verified"] is True
    assert ext["totals"]["files"] == 5

    ver_ok = json.loads(resps[1]["result"]["content"][0]["text"])
    assert resps[1]["result"]["isError"] is False
    assert ver_ok["ok"] is True
    assert ver_ok["verified_files"] == 6  # 5 CSVs + manifest.json

    # Tamper with one CSV and confirm verify fails cleanly
    gh_csv = out_dir / "github_members.csv"
    gh_csv.write_bytes(gh_csv.read_bytes() + b"\n")
    tamper_res = _call_rpc(
        [
            {
                "jsonrpc": "2.0",
                "id": 22,
                "method": "tools/call",
                "params": {"name": "verify_bundle_checksums", "arguments": {"bundle_dir": str(out_dir)}},
            }
        ]
    )
    assert tamper_res[0]["result"]["isError"] is True
    tamper_payload = json.loads(tamper_res[0]["result"]["content"][0]["text"])
    assert tamper_payload["ok"] is False
    assert any("TAMPERED" in e for e in tamper_payload["errors"])


def test_unknown_tool_and_path_traversal() -> None:
    resps = _call_rpc(
        [
            {"jsonrpc": "2.0", "id": 30, "method": "tools/call", "params": {"name": "does_not_exist", "arguments": {}}},
            {
                "jsonrpc": "2.0",
                "id": 31,
                "method": "tools/call",
                "params": {"name": "extract_access_review_bundle", "arguments": {"out_dir": "../escape"}},
            },
        ]
    )
    assert resps[0]["error"]["code"] == -32602
    assert resps[1]["result"]["isError"] is True
    err_payload = json.loads(resps[1]["result"]["content"][0]["text"])
    assert "traversal" in err_payload["error"].lower()
