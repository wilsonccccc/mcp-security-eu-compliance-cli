# mcp-security-eu-compliance-cli

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-virilepeak-mcp-security-eu-compliance-cli-ebd47662/badge.svg)](https://www.tensorblock.co/mcp/servers/github-virilepeak-mcp-security-eu-compliance-cli-ebd47662)

Zero-dependency Python 3.9+ CLI & GitHub Action to audit **MCP tool schemas**, redact **EU AI Act Art. 12 LLM logs** (with tamper-evident SHA-256 hash chains), scan **n8n workflow JSON**, and verify **NIS2 Art. 21 HTTP security headers**.

- **Zero pip dependencies:** pure Python 3.9+ standard library (`mcp_eu_audit.py`).
- **CI-ready:** strict exit codes (`0` pass, `1` findings under `--strict`, `2` usage/input error) and `--json` output on every command.
- **SSRF-safe:** live `nis2-headers` scans enforce HTTPS and reject private, loopback, and link-local IP targets.

## Official MCP Server (`io.github.VirilePeak/mcp-security-eu-compliance`)

Run directly as a zero-dependency **Model Context Protocol (MCP)** stdio server exposing 5 deterministic tools (`redact_eu_ai_act_art12_logs`, `audit_nis2_security_headers`, `validate_mcp_tool_json_schema`, `scan_prompt_injection_and_mcp_poisoning`, `audit_github_actions_sha_pins`):

```json
{
  "mcpServers": {
    "mcp-security-eu-compliance": {
      "command": "python3",
      "args": ["-u", "/path/to/mcp-security-eu-compliance-cli/mcp_security_server.py"]
    }
  }
}
```

- **Self-test MCP JSON-RPC round-trip:** `python3 mcp_security_server.py --self-test`
- **Official MCP Registry:** `https://registry.modelcontextprotocol.io/v0.1/servers?search=mcp-security-eu-compliance`
- **One-click `.mcpb` bundle:** download `mcp-security-eu-compliance.mcpb` from [Releases](https://github.com/VirilePeak/mcp-security-eu-compliance-cli/releases).

## Quickstart

```bash
git clone https://github.com/VirilePeak/mcp-security-eu-compliance-cli.git
cd mcp-security-eu-compliance-cli

# 1. Audit MCP tools/list JSON schema for poisoning, missing bounds & destructiveHint
python3 mcp_eu_audit.py mcp-schema examples/sample_mcp_tools.json --strict --json

# 2. Redact EU PII/secrets from LLM JSONL logs & seal with a SHA-256 hash chain
python3 mcp_eu_audit.py eu-ai-act-redact examples/sample_llm_logs.jsonl --out sealed.jsonl --strict --json

# 3. Scan exported n8n workflow JSON for hardcoded secrets, open webhooks & SSRF
python3 mcp_eu_audit.py n8n-workflow examples/sample_n8n_workflow.json --strict --json

# 4. Audit NIS2 Art. 21 security headers (offline file or public https:// URL)
python3 mcp_eu_audit.py nis2-headers examples/sample_headers.txt --offline-file --strict --json
```

### Example JSON Output

```json
{
  "check": "mcp-schema",
  "toolsScanned": 1,
  "findingCount": 0,
  "score": 100,
  "findings": []
}
```

```json
{
  "check": "eu-ai-act-redact",
  "recordsProcessed": 2,
  "redactionCounts": {},
  "totalRedactions": 0,
  "chainRootSha256": "...",
  "findingCount": 0,
  "findings": []
}
```

## GitHub Action Usage

```yaml
name: MCP & EU Security Gate
on: [pull_request]
permissions:
  contents: read
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: VirilePeak/mcp-security-eu-compliance-cli@v0.1.0
        with:
          command: mcp-schema
          target: examples/sample_mcp_tools.json
          strict: "true"
          json: "true"
```

## What Each Check Covers

| Subcommand | Rules | Protects Against |
| --- | --- | --- |
| `mcp-schema` | `MCP-001`..`MCP-008` | Invisible Unicode smuggling, prompt-injection in descriptions, missing `additionalProperties: false`, unbounded strings/arrays, missing `destructiveHint` |
| `eu-ai-act-redact` | `AIACT-001`..`AIACT-005` | Missing Art. 12 traceability fields (`timestamp`, `model`, `trace_id`), unredacted EU IBANs/emails/IPv4/JWTs/API keys, log tampering via `prev_hash` -> `entry_hash` SHA-256 chain |
| `n8n-workflow` | `N8N-001`..`N8N-005` | Hardcoded API keys/tokens, unauthenticated webhooks, `executeCommand`/`ssh` nodes, unsafe JS `Code` primitives, dynamic SSRF URLs |
| `nis2-headers` | `NIS2-HDR`, `NIS2-HSTS` | Missing HSTS, CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, weak HSTS directives |

## Interactive Zero-Upload Browser Equivalents (100% Client-Side)

Prefer inspecting snippets directly in your browser with zero uploads and no signup? Use the matching free client-side tools maintained by PnLAgents:

| Capability | Free Browser Tool (Client-Side) |
| --- | --- |
| MCP JSON-Schema Hardening & Validator | [pnlagents.com/tools/mcp-json-schema-tool-validator/](https://pnlagents.com/tools/mcp-json-schema-tool-validator/) |
| EU AI Act Art. 12 LLM Log Redactor & Sealer | [pnlagents.com/tools/eu-ai-act-art12-log-redactor/](https://pnlagents.com/tools/eu-ai-act-art12-log-redactor/) |
| n8n & MCP Workflow Security Auditor | [pnlagents.com/tools/n8n-mcp-workflow-security-auditor/](https://pnlagents.com/tools/n8n-mcp-workflow-security-auditor/) |
| Prompt-Injection & Tool-Poisoning Scanner | [pnlagents.com/tools/llm-prompt-injection-mcp-scanner/](https://pnlagents.com/tools/llm-prompt-injection-mcp-scanner/) |
| NIS2 Header & RFC 9116 Generator | [pnlagents.com/tools/nis2-header-generator/](https://pnlagents.com/tools/nis2-header-generator/) |
| GitHub Actions SHA-Pinning Auditor | [pnlagents.com/tools/github-actions-sha-pin-auditor/](https://pnlagents.com/tools/github-actions-sha-pin-auditor/) |
| MCP Zero-Trust Auth & Cost-Cap Generator | [pnlagents.com/tools/mcp-zerotrust-cost-cap-generator/](https://pnlagents.com/tools/mcp-zerotrust-cost-cap-generator/) |
| RAG Hallucination & Faithfulness Eval Checker | [pnlagents.com/tools/rag-faithfulness-eval-checker/](https://pnlagents.com/tools/rag-faithfulness-eval-checker/) |
| Webhook HMAC-SHA256 & Idempotency Tester | [pnlagents.com/tools/webhook-hmac-signature-tester/](https://pnlagents.com/tools/webhook-hmac-signature-tester/) |
| SPF (10-Lookup), DMARC & MTA-STS Generator | [pnlagents.com/tools/spf-dmarc-mta-sts-generator/](https://pnlagents.com/tools/spf-dmarc-mta-sts-generator/) |
| All 13 Free Tools Hub | [pnlagents.com/tools/](https://pnlagents.com/tools/) |

Looking for full drop-in FastAPI/Cloudflare middleware, 100-vector red-team datasets, or production compliance kits? See the self-tested kits with live code previews at [pnlagents.com/products](https://pnlagents.com/products).

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).
