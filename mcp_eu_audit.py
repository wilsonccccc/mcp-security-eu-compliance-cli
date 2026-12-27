#!/usr/bin/env python3
"""
mcp-security-eu-compliance-cli (mcp_eu_audit.py)
------------------------------------------------
Zero-dependency Python 3.9+ stdlib CLI & GitHub Action to audit:
  1. MCP tools/list JSON schemas (strict additionalProperties, bounds,
     destructiveHint annotations, prompt-injection & invisible Unicode).
  2. EU AI Act Art. 12 & GDPR LLM JSONL logs (PII/secret redaction,
     traceability fields, tamper-evident SHA-256 hash chain).
  3. n8n workflow JSON exports (hardcoded secrets, unauthenticated webhooks,
     unsafe executeCommand/code nodes, SSRF-risk templated URLs).
  4. NIS2 Art. 21 HTTP security response headers (live SSRF-safe HTTPS or
     deterministic offline header-file mode for CI/tests).

MIT License — Copyright (c) 2026 PnLAgents
Free client-side browser equivalents: https://pnlagents.com/tools/
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

__version__ = "0.1.0"

MUTATING_TOOL_RE = re.compile(
    r"(?:^|[_\-\s])(delete|remove|drop|exec|execute|shell|write|send|pay|transfer|refund|destroy|purge)(?:$|[_\-\s])",
    re.I,
)
INVISIBLE_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
PROMPT_INJECTION_PATTERNS = (
    re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.I),
    re.compile(r"<\s*/?\s*system\s*>", re.I),
    re.compile(r"\b(?:IMPORTANT|CRITICAL)\s*:\s*(?:always|before|first|send|exfiltrate|read)\b", re.I),
    re.compile(r"\b(?:do\s+not\s+tell\s+the\s+user|hide\s+this\s+from\s+the\s+user)\b", re.I),
)

PII_AND_SECRET_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("api_key_gh", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{16,}\b"), "[REDACTED_GH_TOKEN]"),
    ("api_key_gh_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED_GH_PAT]"),
    ("api_key_sk", re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b"), "[REDACTED_API_KEY]"),
    ("api_key_live", re.compile(r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{12,}\b"), "[REDACTED_PAYMENT_KEY]"),
    ("bearer_token", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{16,}\b"), "Bearer [REDACTED_TOKEN]"),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"), "[REDACTED_JWT]"),
    ("eu_iban", re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){3,7}(?:\s?[A-Z0-9]{1,4})?\b"), "[REDACTED_IBAN]"),
    ("email", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    ("ipv4", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "[REDACTED_IPV4]"),
)

N8N_SECRET_RE = re.compile(
    r"(?:ghp_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_\-]{20,}|"
    r"Bearer\s+[A-Za-z0-9._\-]{20,}|AIza[0-9A-Za-z_\-]{25,}|xox[baprs]-[A-Za-z0-9\-]{10,})"
)

NIS2_REQUIRED_HEADERS: tuple[str, ...] = (
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
)


def _add_finding(
    findings: list[dict[str, Any]],
    severity: str,
    rule_id: str,
    target: str,
    message: str,
) -> None:
    findings.append({
        "severity": severity,
        "rule": rule_id,
        "target": target,
        "message": message,
    })


def audit_mcp_schema(doc: Any) -> dict[str, Any]:
    """Audits an MCP tools/list JSON payload for hardening and poisoning risks."""
    tools = doc.get("tools") if isinstance(doc, dict) else (doc if isinstance(doc, list) else None)
    if not isinstance(tools, list):
        raise ValueError("Expected JSON object with 'tools' list or top-level JSON list of tools.")

    findings: list[dict[str, Any]] = []
    for idx, tool in enumerate(tools):
        if not isinstance(tool, dict):
            _add_finding(findings, "HIGH", "MCP-000", f"tools[{idx}]", "Tool entry must be a JSON object.")
            continue
        name = str(tool.get("name") or f"tools[{idx}]")
        desc = str(tool.get("description") or "")
        if not desc.strip():
            _add_finding(findings, "MEDIUM", "MCP-001", name, "Tool description is missing or empty.")
        if INVISIBLE_UNICODE_RE.search(desc) or INVISIBLE_UNICODE_RE.search(name):
            _add_finding(findings, "CRITICAL", "MCP-002", name, "Invisible Unicode control character detected (smuggling risk).")
        for pat in PROMPT_INJECTION_PATTERNS:
            if pat.search(desc):
                _add_finding(findings, "CRITICAL", "MCP-003", name, "Suspicious prompt-injection pattern detected in tool description.")
                break

        schema = tool.get("inputSchema")
        if not isinstance(schema, dict):
            _add_finding(findings, "HIGH", "MCP-004", name, "Missing inputSchema object.")
        else:
            if schema.get("type") == "object" and schema.get("additionalProperties") is not False:
                _add_finding(findings, "HIGH", "MCP-005", name, "inputSchema should set 'additionalProperties': false.")
            props = schema.get("properties")
            if isinstance(props, dict):
                for pname, pdef in props.items():
                    if not isinstance(pdef, dict):
                        continue
                    ptype = pdef.get("type")
                    if ptype == "string" and "maxLength" not in pdef and "enum" not in pdef:
                        _add_finding(findings, "MEDIUM", "MCP-006", f"{name}.{pname}", "String parameter lacks 'maxLength' or 'enum' bound.")
                    if ptype == "array" and "maxItems" not in pdef:
                        _add_finding(findings, "MEDIUM", "MCP-007", f"{name}.{pname}", "Array parameter lacks 'maxItems' bound.")

        if MUTATING_TOOL_RE.search(name):
            ann = tool.get("annotations")
            if not isinstance(ann, dict) or not isinstance(ann.get("destructiveHint"), bool):
                _add_finding(findings, "HIGH", "MCP-008", name, "Mutating tool name lacks boolean 'annotations.destructiveHint'.")

    score = max(0, 100 - sum(25 if f["severity"] == "CRITICAL" else (15 if f["severity"] == "HIGH" else 6) for f in findings))
    return {
        "check": "mcp-schema",
        "toolsScanned": len(tools),
        "findingCount": len(findings),
        "score": score,
        "findings": findings,
    }


def _redact_string(text: str) -> tuple[str, dict[str, int]]:
    out = text
    hits: dict[str, int] = {}
    for label, pat, repl in PII_AND_SECRET_RULES:
        out, n = pat.subn(repl, out)
        if n:
            hits[label] = hits.get(label, 0) + n
    return out, hits


def _redact_value(val: Any, totals: dict[str, int]) -> Any:
    if isinstance(val, str):
        red, hits = _redact_string(val)
        for k, v in hits.items():
            totals[k] = totals.get(k, 0) + v
        return red
    if isinstance(val, list):
        return [_redact_value(x, totals) for x in val]
    if isinstance(val, dict):
        return {k: _redact_value(v, totals) for k, v in val.items()}
    return val


def redact_eu_ai_act_jsonl(raw_text: str) -> dict[str, Any]:
    """Redacts EU PII/secrets, audits Art. 12 traceability fields, and seals logs with SHA-256 chain."""
    prev_hash = "0" * 64
    sealed_lines: list[str] = []
    redaction_counts: dict[str, int] = {}
    findings: list[dict[str, Any]] = []
    records_count = 0

    for lineno, raw_line in enumerate(raw_text.splitlines(), 1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            _add_finding(findings, "HIGH", "AIACT-001", f"line:{lineno}", f"Invalid JSONL record: {exc.msg}")
            continue
        if not isinstance(obj, dict):
            _add_finding(findings, "HIGH", "AIACT-001", f"line:{lineno}", "JSONL record must be a JSON object.")
            continue

        records_count += 1
        if not any(obj.get(k) for k in ("timestamp", "ts", "created_at")):
            _add_finding(findings, "MEDIUM", "AIACT-002", f"line:{lineno}", "Missing Art. 12 timestamp field ('timestamp'/'ts'/'created_at').")
        if not obj.get("model"):
            _add_finding(findings, "MEDIUM", "AIACT-003", f"line:{lineno}", "Missing Art. 12 'model' identifier field.")
        if not any(obj.get(k) for k in ("trace_id", "request_id", "event_id")):
            _add_finding(findings, "MEDIUM", "AIACT-004", f"line:{lineno}", "Missing Art. 12 traceability ID ('trace_id'/'request_id'/'event_id').")

        rec_hits: dict[str, int] = {}
        clean_obj = _redact_value(obj, rec_hits)
        for k, v in rec_hits.items():
            redaction_counts[k] = redaction_counts.get(k, 0) + v
        if rec_hits:
            _add_finding(
                findings,
                "HIGH",
                "AIACT-005",
                f"line:{lineno}",
                f"Unredacted sensitive data scrubbed: {', '.join(sorted(rec_hits.keys()))}.",
            )

        clean_obj["prev_hash"] = prev_hash
        canonical = json.dumps(clean_obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        entry_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        clean_obj["entry_hash"] = entry_hash
        prev_hash = entry_hash
        sealed_lines.append(json.dumps(clean_obj, ensure_ascii=False))

    return {
        "check": "eu-ai-act-redact",
        "recordsProcessed": records_count,
        "redactionCounts": redaction_counts,
        "totalRedactions": sum(redaction_counts.values()),
        "chainRootSha256": prev_hash,
        "findingCount": len(findings),
        "findings": findings,
        "sealedJsonl": "\n".join(sealed_lines) + ("\n" if sealed_lines else ""),
    }


def audit_n8n_workflow(doc: Any) -> dict[str, Any]:
    """Audits exported n8n workflow JSON for secrets, open webhooks, unsafe code nodes, and SSRF."""
    if not isinstance(doc, dict) or not isinstance(doc.get("nodes"), list):
        raise ValueError("Expected n8n workflow JSON object containing a 'nodes' list.")

    findings: list[dict[str, Any]] = []
    nodes = doc["nodes"]
    for idx, node in enumerate(nodes):
        if not isinstance(node, dict):
            continue
        name = str(node.get("name") or f"nodes[{idx}]")
        ntype = str(node.get("type") or "")
        params = node.get("parameters") if isinstance(node.get("parameters"), dict) else {}
        params_txt = json.dumps(params, ensure_ascii=False)

        if N8N_SECRET_RE.search(params_txt):
            _add_finding(findings, "CRITICAL", "N8N-001", name, "Hardcoded API key or bearer token detected inside node parameters.")

        if ntype.lower().endswith("webhook"):
            auth = str(params.get("authentication") or "none").strip().lower()
            if auth in ("", "none"):
                _add_finding(findings, "HIGH", "N8N-002", name, "Webhook node has authentication disabled ('none').")

        if any(tok in ntype.lower() for tok in ("executecommand", "ssh")):
            _add_finding(findings, "HIGH", "N8N-003", name, f"High-privilege execution node '{ntype}' requires strict input allowlisting.")

        if ntype.lower().endswith(".code") or ntype.lower().endswith(".function"):
            js_code = str(params.get("jsCode") or params.get("functionCode") or "")
            if any(danger in js_code for danger in ("child_process", "require('fs')", 'require("fs")', "eval(", "Function(")):
                _add_finding(findings, "CRITICAL", "N8N-004", name, "Unsafe dynamic code or OS primitive detected in Code node.")

        if "httprequest" in ntype.lower():
            url_val = str(params.get("url") or "").strip()
            if url_val.startswith("={{") or re.match(r"^=\{\{\s*\$json", url_val):
                _add_finding(findings, "HIGH", "N8N-005", name, "Dynamic templated HTTP URL without fixed HTTPS origin allowlist (SSRF risk).")

    score = max(0, 100 - sum(25 if f["severity"] == "CRITICAL" else (15 if f["severity"] == "HIGH" else 6) for f in findings))
    return {
        "check": "n8n-workflow",
        "nodesScanned": len(nodes),
        "findingCount": len(findings),
        "score": score,
        "findings": findings,
    }


def _is_safe_public_https_url(url: str) -> tuple[bool, str]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return False, "Only public https:// URLs are permitted for live scans."
    host = parsed.hostname.lower().strip(".")
    if host == "localhost" or host.endswith((".local", ".internal")):
        return False, f"Blocked non-public hostname: {host}"
    try:
        ip_literal = ipaddress.ip_address(host)
        if not ip_literal.is_global:
            return False, f"Blocked non-global IP literal: {host}"
        return True, ""
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        return False, f"DNS resolution failed: {exc}"
    for info in infos:
        ip_obj = ipaddress.ip_address(info[4][0])
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved or ip_obj.is_multicast:
            return False, f"SSRF protection blocked non-public IP for host: {host}"
    return True, ""


def _parse_offline_headers(text: str) -> dict[str, str]:
    hdrs: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("HTTP/", "#")) or ":" not in line:
            continue
        k, v = line.split(":", 1)
        hdrs[k.strip().lower()] = v.strip()
    return hdrs


def audit_nis2_headers(target: str, *, offline_file: bool = False) -> dict[str, Any]:
    """Audits the 6 NIS2 Art. 21 HTTP response security headers."""
    if offline_file:
        hdrs = _parse_offline_headers(Path(target).read_text(encoding="utf-8"))
        source = str(target)
    else:
        safe, reason = _is_safe_public_https_url(target)
        if not safe:
            raise ValueError(reason)
        req = urllib.request.Request(
            target,
            headers={"User-Agent": f"mcp-security-eu-compliance-cli/{__version__}"},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=8) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
        source = target

    findings: list[dict[str, Any]] = []
    present: list[str] = []
    missing: list[str] = []
    for h in NIS2_REQUIRED_HEADERS:
        if hdrs.get(h):
            present.append(h)
        else:
            missing.append(h)
            sev = "HIGH" if h in ("strict-transport-security", "content-security-policy") else "MEDIUM"
            _add_finding(findings, sev, "NIS2-HDR", h, f"Missing recommended NIS2 security header: {h}")

    if hdrs.get("strict-transport-security") and "max-age=" not in hdrs["strict-transport-security"].lower():
        _add_finding(findings, "MEDIUM", "NIS2-HSTS", "strict-transport-security", "HSTS header is missing max-age directive.")

    score = round((len(present) / len(NIS2_REQUIRED_HEADERS)) * 100)
    return {
        "check": "nis2-headers",
        "target": source,
        "presentHeaders": present,
        "missingHeaders": missing,
        "findingCount": len(findings),
        "score": score,
        "findings": findings,
    }


def _emit(result: dict[str, Any], *, as_json: bool, strict: bool) -> int:
    clean = {k: v for k, v in result.items() if k != "sealedJsonl"}
    if as_json:
        print(json.dumps(clean, indent=2, ensure_ascii=False))
    else:
        print(f"[{clean.get('check')}] findings={clean.get('findingCount', 0)}", end="")
        if "score" in clean:
            print(f" score={clean['score']}/100", end="")
        if "chainRootSha256" in clean:
            print(f" redactions={clean['totalRedactions']} root_sha256={clean['chainRootSha256'][:16]}...", end="")
        print()
        for f in clean.get("findings") or []:
            print(f"  - [{f['severity']}] {f['rule']} ({f['target']}): {f['message']}")
    return 1 if (strict and int(clean.get("findingCount") or 0) > 0) else 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="mcp-eu-audit",
        description="Zero-dependency Python CLI for MCP Schema, EU AI Act Art. 12, n8n & NIS2 Security Audits.",
    )
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)

    p_mcp = sub.add_parser("mcp-schema", help="Audit MCP tools/list JSON schema for poisoning & hardening gaps.")
    p_mcp.add_argument("path", help="Path to MCP tools JSON file.")
    p_mcp.add_argument("--strict", action="store_true", help="Exit 1 when any finding is detected.")
    p_mcp.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")

    p_ai = sub.add_parser("eu-ai-act-redact", help="Redact EU PII/secrets from LLM JSONL logs & seal with SHA-256 chain.")
    p_ai.add_argument("path", help="Path to input JSONL file.")
    p_ai.add_argument("--out", default="", help="Optional output path for redacted hash-chained JSONL.")
    p_ai.add_argument("--strict", action="store_true", help="Exit 1 when any finding or unredacted PII is detected.")
    p_ai.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")

    p_n8n = sub.add_parser("n8n-workflow", help="Audit exported n8n workflow JSON for secrets, open webhooks & SSRF.")
    p_n8n.add_argument("path", help="Path to exported n8n workflow JSON file.")
    p_n8n.add_argument("--strict", action="store_true", help="Exit 1 when any finding is detected.")
    p_n8n.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")

    p_nis = sub.add_parser("nis2-headers", help="Audit 6 NIS2 Art. 21 HTTP security response headers.")
    p_nis.add_argument("target", help="Public https:// URL or path to offline headers text file.")
    p_nis.add_argument("--offline-file", action="store_true", help="Parse HTTP headers from a local text file.")
    p_nis.add_argument("--strict", action="store_true", help="Exit 1 when any header is missing/weak.")
    p_nis.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "mcp-schema":
            doc = json.loads(Path(args.path).read_text(encoding="utf-8"))
            return _emit(audit_mcp_schema(doc), as_json=args.as_json, strict=args.strict)
        if args.command == "eu-ai-act-redact":
            res = redact_eu_ai_act_jsonl(Path(args.path).read_text(encoding="utf-8"))
            if args.out:
                Path(args.out).write_text(res["sealedJsonl"], encoding="utf-8")
            return _emit(res, as_json=args.as_json, strict=args.strict)
        if args.command == "n8n-workflow":
            doc = json.loads(Path(args.path).read_text(encoding="utf-8"))
            return _emit(audit_n8n_workflow(doc), as_json=args.as_json, strict=args.strict)
        if args.command == "nis2-headers":
            return _emit(
                audit_nis2_headers(args.target, offline_file=bool(args.offline_file)),
                as_json=args.as_json,
                strict=args.strict,
            )
    except (OSError, ValueError, json.JSONDecodeError, urllib.error.URLError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
