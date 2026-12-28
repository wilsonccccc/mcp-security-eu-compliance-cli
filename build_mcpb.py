#!/usr/bin/env python3
"""Builds mcp-security-eu-compliance.mcpb and updates server.json with exact SHA-256."""

from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VERSION = "0.2.0"
BUNDLE_NAME = "mcp-security-eu-compliance.mcpb"
OUT_BUNDLE = ROOT / BUNDLE_NAME
REPO_URL = "https://github.com/VirilePeak/mcp-security-eu-compliance-cli"
SERVER_ID = "io.github.VirilePeak/mcp-security-eu-compliance"


def build() -> dict:
    manifest = {
        "manifest_version": "0.4",
        "name": "mcp-security-eu-compliance",
        "display_name": "MCP Security, EU AI Act & NIS2 Auditor",
        "version": VERSION,
        "description": "Zero-dep MCP server: EU AI Act Art.12 log redaction, NIS2 headers, schema & CI SHA-pin audits.",
        "author": {"name": "PnLAgents", "url": "https://pnlagents.com"},
        "license": "MIT",
        "server": {
            "type": "python",
            "entry_point": "server/mcp_security_server.py",
            "mcp_config": {
                "command": "python3",
                "args": ["-u", "${__dirname}/server/mcp_security_server.py"],
            },
        },
        "keywords": ["mcp", "security", "eu-ai-act", "nis2", "prompt-injection", "github-actions"],
    }
    with zipfile.ZipFile(OUT_BUNDLE, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", json.dumps(manifest, indent=2) + "\n")
        zf.write(ROOT / "mcp_security_server.py", arcname="server/mcp_security_server.py")
        zf.write(ROOT / "mcp_eu_audit.py", arcname="server/mcp_eu_audit.py")

    digest = hashlib.sha256(OUT_BUNDLE.read_bytes()).hexdigest()
    desc = "Zero-dep MCP server: EU AI Act Art.12 log redaction, NIS2 headers, schema & CI SHA-pin audits."
    assert len(desc) <= 100, f"Description too long: {len(desc)}"
    server_json = {
        "$schema": "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
        "name": SERVER_ID,
        "title": "MCP Security, EU AI Act & NIS2 Auditor",
        "description": desc,
        "version": VERSION,
        "repository": {"url": REPO_URL, "source": "github"},
        "packages": [
            {
                "registryType": "mcpb",
                "identifier": f"{REPO_URL}/releases/download/v{VERSION}/{BUNDLE_NAME}",
                "fileSha256": digest,
                "transport": {"type": "stdio"},
            }
        ],
    }
    (ROOT / "server.json").write_text(json.dumps(server_json, indent=2) + "\n", encoding="utf-8")
    return {"bundle": BUNDLE_NAME, "sha256": digest, "bytes": OUT_BUNDLE.stat().st_size, "server": SERVER_ID, "version": VERSION}


if __name__ == "__main__":
    print(json.dumps(build(), indent=2))
