# Self-Scan Suppressions (`purpleguard.toml`)

This document explains every `[sast.per_file_ignores]` exemption used when PurpleGuard scans its own repository in CI.

Exemptions are **explicitly pinned and audited** by [`tests/test_per_file_ignores_audit.py`](tests/test_per_file_ignores_audit.py) so they cannot grow quietly. Currently: **8 path patterns, 11 rule-exemption entries**.

| Path Pattern | Ignored Rule(s) | Justification |
| --- | --- | --- |
| `tests/fixtures/**` | `*` | Intentional vulnerable sample files used as positive-control test inputs across SAST, Secrets, and IaC tests. |
| `tests/test_core_engine.py` | `secrets.private-key`, `secrets.generic-assignment`, `secrets.jwt-token` | Synthetic fake credentials embedded inline to assert secret detector precision and redaction. |
| `tests/test_traceability_fixes.py` | `secrets.generic-assignment`, `sast.cwe-022.path-traversal` | Inline test strings asserting secret redaction and path-traversal detection regressions. |
| `tests/test_inputs_cli.py` | `sast.cwe-022.path-traversal` | CLI test harness reading temp paths created by `unittest`. |
| `codereview/config.py` | `sast.cwe-022.path-traversal` | Local CLI config reader loading user-specified config paths (not untrusted HTTP input). |
| `codereview/protocol.py` | `sast.cwe-022.path-traversal` | Local CLI protocol reader loading repo/spec files from the local filesystem. |
| `adapters/mcp/server.py` | `sast.cwe-022.path-traversal` | Local MCP adapter reading repo files scoped to the workspace. |
| `codereview/providers/**` | `sast.cwe-918.ssrf` | Outbound HTTP calls to user-configured LLM provider endpoints (from config/env, not untrusted request input). |

## Policy

- Adding a new exemption or widening an existing glob requires updating **both** `tests/test_per_file_ignores_audit.py` and this table in the same PR.
- Prefer per-rule suppressions over `"*"`.
