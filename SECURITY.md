# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.1.x   | Yes       |
| < 1.1   | No        |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately using GitHub Security Advisories:

- **GitHub Private Vulnerability Reporting:** [Report a vulnerability](https://github.com/juan-s001/purpleguard-code-review/security/advisories/new)

Please include:

- A clear description of the issue and potential impact
- Minimal reproduction steps or a proof-of-concept
- Affected version/commit and engine/module (e.g., `sast`, `iac`, `secrets`, `dast`, `iast`, `pentest`, `codereview`)

We aim to acknowledge reports within 72 hours and coordinate a fix and disclosure timeline with the reporter.

## Scope & Known Design Limits

- **C/C++ heuristic analyzer (`purpleguard/engines/cpp_ast.py`):** Uses a zero-dependency tokenizer, brace-structured statement parser, and regex/heuristic rules without preprocessor expansion, headers, or full type/alias resolution. False positives and false negatives are inherent design limits; treat findings as static triage signals rather than formal verification.
- **DAST & IAST safety guardrails:** DAST is localhost-only by default and performs non-destructive probes; IAST refuses to attach in production environments. Bypassing these guardrails is out of scope for normal use and should not be done against systems without explicit authorization.
- **Built-in SCA database:** Without `--osv-db <path>` (or `purpleguard osv-sync`), the built-in advisory database contains only a minimal smoke-test set of advisories. Zero SCA findings without an offline OSV bundle does not guarantee vulnerability-free dependencies.
- **Self-scan exemptions:** Repository CI self-scan exemptions in `purpleguard.toml` are explicitly pinned and audited by `tests/test_per_file_ignores_audit.py` so exemptions cannot grow silently.
