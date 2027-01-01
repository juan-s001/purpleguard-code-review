# PurpleGuard

[![PurpleGuard CI](https://github.com/juan-s001/purpleguard-code-review/actions/workflows/purpleguard-ci.yml/badge.svg)](https://github.com/juan-s001/purpleguard-code-review/actions/workflows/purpleguard-ci.yml)
[![PyPI version](https://img.shields.io/pypi/v/purpleguard.svg)](https://pypi.org/project/purpleguard/)

![purpleguard-code-review hero](docs/images/hero.svg)

**Local-first, zero-dependency deterministic AppSec scanner (7 engines: SAST, Secrets, IaC, SCA + SBOM, DAST, IAST, Pentest).**

Includes an optional companion CLI — **`codereview`** — for model-agnostic PR reviews (requires LLM API keys).

```bash
# Install from PyPI (zero required dependencies, Python 3.11+)
pipx install purpleguard               # isolated CLI install (recommended)
pip install purpleguard                # or into a virtualenv
pip install "purpleguard[treesitter]"  # optional Tree-sitter extra

# First scan (skip test fixtures for high-signal results)
purpleguard init
purpleguard scan . --exclude-tests --fail-on high
```

### Trust Boundary (Two Tools, Separate Guarantees)

- **PurpleGuard (`purpleguard`) — Primary tool (deterministic, zero network by default):** Runs 7 corpus-tested security engines (**SAST, Secrets, IaC, SCA + SBOM, DAST, IAST, Assisted Pentest**) producing one normalized finding list ranked by `severity × confidence`, cross-engine correlation (`CONFIRMED`), baselines, SARIF 2.1.0, and a CI gate — with **no LLM guesswork and no cloud upload**.
- **Companion: `codereview` (optional, probabilistic, requires API keys):** A 7-stage, model-agnostic PR reviewer (**Muse, Gemini, Claude, Ergo, Kimi, or any OpenAI-compatible model**) across dimensions **D1–D14** with a stage-5 evidence gate, 13 language packs (95 rules), and a deterministic verdict engine.

When combined (`codereview review ... --purpleguard`), PurpleGuard’s deterministic `D5` (Security) findings flow into the review report and verdict trace — an LLM can explain impact in context, **never** invent or dismiss a deterministic security finding.

---

## Architecture & Seven Security Engines

![purpleguard-code-review architecture](docs/images/purpleguard-architecture.svg)

| Engine | Status | Targets / Formats | Key Capabilities |
|---|:---:|---|---|
| **SAST** | `ready` | **C/C++**, **Python**, **JS/TS**, **Go**, **Java** | **C/C++ heuristic memory-safety & taint analyzer** (`cpp_ast.py`: tokenizer + regex/rule-based; `CWE-190/122`, `CWE-787/121`, `CWE-416/415`, `CWE-404/401/775`, `CWE-134/242/676`) with SARIF 2.1.0 `codeFlows`; Python AST + bounded inter-procedural taint; 41+ multi-language rules; Semgrep-style `[[sast.custom_rules]]`. |
| **Secrets** | `ready` | Any source/config file + **Git history** | AWS, GitHub, Stripe, OpenAI, Anthropic, PyPI, npm, SendGrid, Slack, PEM keys, DB URIs, high-entropy assignments, `[[secrets.custom_rules]]`, `--git-history` commit diff scanning, strict redaction everywhere, `rotate-first` remediation. |
| **IaC** | `ready` | Terraform, Kubernetes, Dockerfile, CloudFormation | **Terraform cross-resource S3 graph checks**, Kubernetes Pod Security Standards & `cluster-admin` RBAC, Dockerfile (`:latest`, `ADD http`, `chmod 777`, root user, hardcoded `ENV`/`ARG` secrets), CloudFormation ingress/encryption/IAM. |
| **SCA** | `ready` | `requirements.txt`, `poetry.lock`, `package-lock.json`, `go.mod`/`go.sum`, `Cargo.lock` | Offline OSV advisory matching (`--osv-db` or `osv-sync`), **bundled 26-advisory snapshot** (`purpleguard/data/advisories.osv.json`, refreshed via `.github/workflows/osv-snapshot.yml` artifact), **static import reachability prioritization** (`[REACHABLE]` vs `[LOCKFILE-ONLY]`), local **CycloneDX 1.5** & **SPDX 2.3** SBOM generation, zero auto-bump. |
| **DAST** | `ready (GET probes)` | Localhost HTTP/REST/GraphQL apps | Code-to-API route discovery (Flask, FastAPI, Express, Go, OpenAPI), **localhost-only by default**, request budgets, non-destructive probes (CSP/HSTS/XCTO/XFO, cookies, CORS, `.env`/`.git/HEAD`, `TRACE`, GraphQL introspection, stack-trace & redacted PII leakage, benign canary reflection, error-based GET SQLi probe). |
| **IAST** | `ready (test-only)` | Python test suites (`sys.addaudithook`) | `IASTSession` runtime sensor mapping live sinks (`eval`/`exec`, `os.system`/`subprocess`, `pickle`, `..` path traversal, dynamic SQL) to `(file, line, symbol)` for SAST+IAST confirmation; **strictly blocked in production**. |
| **Pentest** | `workflow` | Scoped engagements | Assisted human-in-the-loop workflow (not an autonomous detector): **HMAC-SHA256 / SSH-ED25519 signed scope** (`sign-scope`), OWASP WSTG `plan`, manual finding `record` ledger (correlates with SAST/DAST into `CONFIRMED`), and scoped non-destructive `retest` (`verified-fixed` vs `still-open`). |

### Non-Negotiable Guardrails
- **Local-first, zero cloud upload**: No source code, SBOMs, or telemetry leave your machine during PurpleGuard scans.
- **No LLM as a detector**: Every PurpleGuard detection is deterministic, reproducible, and corpus-tested.
- **No auto-fix or auto-bump**: Reports concrete fixes and version recommendations without silently mutating code or lockfiles.
- **Strict secret redaction**: Raw credentials never appear in terminal output, JSON, SARIF, GitLab reports, PR comments, or baselines (irreversible salted SHA-256 fingerprints).
- **Asymmetric correlation**: Corroborating engines (including external `--import-sarif` from Semgrep, Gitleaks, Checkov, Trivy, or CodeQL) upgrade findings to `CONFIRMED` with boosted confidence; **a DAST or IAST miss never deletes or downgrades a SAST finding**.
- **Runtime interlocks**: DAST refuses non-loopback hosts unless explicitly allowlisted; IAST refuses to attach in production environments; Pentest refuses to run without an unexpired, cryptographically verified scope file.

Full specifications: [docs/purpleguard/DESIGN.md](docs/purpleguard/DESIGN.md) · [docs/purpleguard/REQUIREMENTS.md](docs/purpleguard/REQUIREMENTS.md) · [docs/purpleguard/DECISIONS.md](docs/purpleguard/DECISIONS.md).

---

## C/C++ Memory-Safety Benchmark (Real Upstream NIST Juliet 1.3 + Regression Suite)

PurpleGuard publishes **both** real upstream NIST SARD Juliet C/C++ 1.3 results ([benchmarks/cpp/UPSTREAM_JULIET_RESULTS.md](benchmarks/cpp/UPSTREAM_JULIET_RESULTS.md)) and its built-in synthetic regression suite ([benchmarks/cpp/RESULTS.md](benchmarks/cpp/RESULTS.md)):

| Suite | Pairs (Files) | Recall (TPR) | FPR (Patched) | Precision | F1 | Status |
|---|---:|---:|---:|---:|---:|---|
| **Upstream NIST Juliet C/C++ 1.3 (live CI `juliet-ci`)** | 400 (800) | **0.625** | **0.062** | **0.909** | **0.741** | Verified in CI |
| ↳ *Strong group: `CWE-134` (0.940) / `CWE-415` (1.000) / `CWE-416` (1.000) / `CWE-401` (0.840, 0.000 FPR)* | 200 (400) | — | — | — | — | Per-CWE floors |
| ↳ *Weak group: `CWE-404` (0.520) / `CWE-190` (0.480) / `CWE-121` (0.160) / `CWE-122` (0.060)* | 200 (400) | — | — | — | — | Per-CWE floors |
| *Earlier local Juliet sample (non-CI)* | 400 (800) | 0.760 | 0.115 | 0.869 | 0.811 | Historical |
| **Built-In Synthetic Regression Suite** (templates + 12 CVE-inspired patterns) | 220 (440) | **1.000** | **0.000** | **1.000** | **1.000** | Regression only |

```bash
# Built-in synthetic regression suite
python3 benchmarks/cpp/fetch_corpus.py
python3 benchmarks/cpp/eval_cpp.py --write-results

# Real upstream NIST SARD Juliet C/C++ evaluation
python3 benchmarks/cpp/fetch_corpus.py --from-juliet-dir /path/to/juliet-test-suite-c/testcases --max-per-cwe 50
python3 benchmarks/cpp/eval_cpp.py
```

---

## Turnkey Zero-API-Key CI Gates

### GitLab CI (Merge Request SAST Gate + Optional Inline Discussions)
Drop into `.gitlab-ci.yml` — runs diff-scoped on MRs, honors `.purpleguard-baseline.json`, and uploads `artifacts:reports:sast` (`v15.0.7`) + SARIF:

```yaml
include:
  - remote: "https://raw.githubusercontent.com/juan-s001/purpleguard-code-review/main/templates/gitlab/purpleguard-sast.gitlab-ci.yml"
```

### GitHub Actions (Composite Action + Code Scanning SARIF `codeFlows`)

```yaml
- uses: juan-s001/purpleguard-code-review@main
  with:
    diff-base: origin/main
    fail-on: high
```

---

## Quickstart

### 1. Deterministic AppSec CLI (No API Key Needed)

```bash
cd purpleguard-code-review

# List all 7 engines and status
python3 -m purpleguard engines

# Scan a repository, file, or PR diff
python3 -m purpleguard scan path/to/repo
python3 -m purpleguard scan path/to/repo --diff main --config purpleguard.toml
python3 -m purpleguard scan path/to/repo --git-history --git-max-commits 100

# Export SARIF 2.1.0 (with C/C++ codeFlows) or GitLab SAST v15 JSON
python3 -m purpleguard scan path/to/repo --format sarif -o results.sarif
python3 -m purpleguard scan path/to/repo --format gitlab-sast -o gl-sast-report.json

# Correlate external scanner SARIF (Semgrep, Gitleaks, Checkov, Trivy, CodeQL) into one gate
python3 -m purpleguard scan path/to/repo --import-sarif semgrep.sarif

# Create & apply a unified baseline (irreversible secret hashes, optional expires_at)
python3 -m purpleguard baseline create path/to/repo -o .purpleguard-baseline.json
python3 -m purpleguard scan path/to/repo --baseline .purpleguard-baseline.json

# Generate local CycloneDX 1.5 or SPDX 2.3 SBOM
python3 -m purpleguard sbom path/to/repo --format cyclonedx -o sbom.cdx.json

# Opt-in offline OSV advisory cache sync (once; `purpleguard scan` itself stays 100% offline)
python3 -m purpleguard osv-sync --ecosystems PyPI,npm,Go --output ~/.cache/purpleguard/osv

# Post / deduplicate / auto-resolve inline MR or PR findings by fingerprint
python3 -m purpleguard ci-comment --report report.json --platform gitlab --dry-run
```

### 2. Localhost DAST & Signed-Scope Assisted Pentest

```bash
# Safe, non-destructive localhost DAST probes
python3 -m purpleguard scan path/to/repo --engines sast,dast --dast-url http://127.0.0.1:8080

# Assisted Pentest lifecycle (HMAC-SHA256 signed scope required)
python3 -m purpleguard pentest sign-scope --targets http://127.0.0.1:8080 --signer sec@example.com --key <64-hex-key> -o scope.json
python3 -m purpleguard pentest plan path/to/repo --scope scope.json --key <64-hex-key> -o plan.md
python3 -m purpleguard pentest record --ledger ledger.json --title "BOLA on /api/orders" --cwe CWE-639 --severity high --summary "..." --remediation "..."
python3 -m purpleguard pentest retest --previous-report prev.json --url http://127.0.0.1:8080 --scope scope.json --key <64-hex-key>
```

### 3. Multi-Model Code Review + `--purpleguard` Bridge

```bash
# Ergo only: pip install boto3   (all other providers + PurpleGuard use Python stdlib only)
cp .env.example .env   # fill in ONLY the key(s) you use; .env is gitignored

# Inspect registered models or preview the exact review prompt (no tokens, no keys)
python3 -m codereview list-models
python3 -m codereview review tests/fixtures/vulnerable_sample.py --model claude --dry-run

# Run multi-model review + deterministic PurpleGuard D5 security findings
python3 -m codereview review path/to/file.py --model claude --purpleguard
python3 -m codereview review diff:main --model gemini --purpleguard --format json --out review.json

# Author self-check (FR-14) or two-axis Standards vs Spec mode
python3 -m codereview self-check path/to/file.py
python3 -m codereview review diff:main --model claude --mode two-axis --spec docs/spec.md --standards CONTRIBUTING.md
```

---

## Configuring Rules (`purpleguard.toml`)

Zero-dependency TOML configuration (Python `tomllib`) supports rule toggles, severity overrides, path-scoped ignores, custom sinks/sanitizers, and declarative SAST/Secrets rules.

> **Note on self-scan & SCA offline DB:** This repository's CI self-scan (`purpleguard scan . --config purpleguard.toml`) uses explicit per-rule `per_file_ignores` in [purpleguard.toml](purpleguard.toml) (no `"*"` blanket ignores — documented in [SUPPRESSIONS.md](SUPPRESSIONS.md) and pinned by `tests/test_per_file_ignores_audit.py`). For SCA, scans stay **100% offline** with fallback order: `--osv-db` / `PURPLEGUARD_OSV_DB` → `~/.cache/purpleguard/osv` → bundled `purpleguard/data/advisories.osv.json` (**26 curated CVEs** across PyPI/npm/Go/crates.io) → minimal built-in fallback (6 CVEs). Run `purpleguard osv-sync` for full ecosystem coverage.

```toml
[sast]
disable = ["sast.cwe-489.debug-enabled"]

[sast.severity_overrides]
"sast.cwe-327.weak-crypto" = "high"

[sast.per_file_ignores]
"tests/**" = ["sast.cwe-330.weak-randomness", "sast.cwe-094.code-injection"]

[sast.custom]
extra_sql_sinks = ["db.raw_query"]
extra_path_sanitizers = ["clean_filename"]

[[sast.custom_rules]]
id = "sast.custom.no-legacy-cipher"
title = "Deprecated internal cipher wrapper"
cwe = "CWE-327"
severity = "high"
languages = ["py", "cpp"]
pattern = "legacy_encrypt\\("

[[secrets.custom_rules]]
id = "secrets.custom.internal-tok"
title = "Hardcoded internal service token"
pattern = "(SVC_LIVE_[a-f0-9]{32})"
severity = "critical"

[gate]
fail_on = "high"
```

---

## Multi-Model Review Standard & Verdict Engine

![how code-review works](docs/images/architecture.svg)

One review standard (`standard/`, `protocol/`, `schemas/`, `prompts/`, `profiles/`), one canonical finding contract across dimensions **D1–D14**, and thin swappable model adapters:

| Model | Env var | Default model | Notes |
|---|---|---|---|
| Muse | `MUSE_API_KEY`, `MUSE_BASE_URL` | `muse-spark` | OpenAI-compatible. Override model with `MUSE_MODEL`. |
| Gemini | `GEMINI_API_KEY` (or `GOOGLE_API_KEY`) | `gemini-2.5-pro` | Google GenAI REST. Override: `GEMINI_MODEL`. |
| Claude | `ANTHROPIC_API_KEY` | `claude-sonnet-4-5` | Anthropic Messages API. Override: `ANTHROPIC_MODEL`. |
| Ergo | `AWS_BEARER_TOKEN_BEDROCK` | `global.amazon.ergo-1.0` | Bedrock Converse (`us-west-2`, optional `boto3`). |
| Kimi | `MOONSHOT_API_KEY` | `kimi-k2` | Moonshot (`https://api.moonshot.ai/v1`). Override: `MOONSHOT_MODEL`. |
| Generic | `OPENAI_COMPATIBLE_API_KEY`, `OPENAI_COMPATIBLE_BASE_URL`, `OPENAI_COMPATIBLE_MODEL` | `gpt-4o` | Any OpenAI-compatible endpoint (or add in `<10` lines in `codereview.yaml`). |

### Deterministic Verdict Precedence (`codereview/verdict.py`)
First rule that matches wins:
1. **`REQUEST_CHANGES` (exit `10`)**: Any open `Blocker`, or any open `Major` in `strict`/`standard` profiles (including PurpleGuard Critical/High `D5` findings).
2. **`INCONCLUSIVE` (exit `12`)**: Coverage below profile minimum (`0.7` strict/standard, `0.5` lenient) or unreadable config (fail closed).
3. **`NEEDS_HUMAN` (exit `11`)**: No blocking findings, but changed paths touch an **FR-11 escalation area** (`protocol/escalation.yaml`: authn, authz, crypto, payments, migrations, new dependencies, infra permissions, concurrency).
4. **`APPROVE_WITH_COMMENTS` (exit `0`)**: Only non-blocking findings remain.
5. **`APPROVE` (exit `0`)**: No open findings above praise.

### Exit Codes

| `purpleguard` Exit | Meaning | `codereview` Exit | Meaning |
|---:|---|---:|---|
| `0` | CI gate passed | `0` | `APPROVE` / `APPROVE_WITH_COMMENTS` |
| `1` | Policy violation (active finding ≥ threshold) | `10` | `REQUEST_CHANGES` |
| `2` | Config, scope signature, or guardrail violation | `11` / `12` | `NEEDS_HUMAN` / `INCONCLUSIVE` |
| `3` | Internal engine error | `1` / `2` | Tool error / CLI usage error |

---

## Verification & Test Suites

Pure Python stdlib `unittest` — no external test runner required:

```bash
# Full 202+ test unit, corpus, benchmark, guardrail & integration suite
python3 -m unittest discover -s tests -v

# Built-in synthetic C/C++ regression suite (208 Juliet-modeled template pairs + 12 CVE-inspired patterns)
python3 benchmarks/cpp/fetch_corpus.py
python3 benchmarks/cpp/eval_cpp.py

# Language packs, MCP/CI/skill adapters, and 26-case Golden Suite validators
python3 languages/validate.py               # 95 rules across 13 packs, OK
python3 adapters/smoke_test.py              # 7 adapter tests, OK
python3 golden/runner.py validate           # 26 golden cases, OK
python3 golden/tests_negative_controls.py   # 11 negative controls, OK
```

See [SUPPRESSIONS.md](SUPPRESSIONS.md) for the audited `purpleguard.toml` self-scan exemptions, [SECURITY.md](SECURITY.md) for vulnerability reporting & scope, and [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines.

---

## Repository Layout

```
purpleguard/                  Deterministic 7-engine AppSec CLI (`python3 -m purpleguard`)
  cli.py  config.py           scan / baseline / sbom / pentest / ci-comment + purpleguard.toml
  models.py  correlation.py   Unified Finding model (severity x confidence) + cross-engine confirmation
  guardrails.py  gate.py      Redaction, localhost DAST, non-prod IAST, signed scope, CI policy gate
  baseline.py  reporters.py   Unified baseline + Terminal / JSON / SARIF 2.1.0 / GitLab SAST v15 / Markdown
  sarif_import.py             External SARIF 2.1.0 importer (Semgrep, Gitleaks, Checkov, Trivy, CodeQL)
  ci_comment.py               Idempotent fingerprint-tracked GitLab MR & GitHub PR comment publisher
  engines/
    cpp_ast.py                C/C++ heuristic memory-safety & taint analyzer (tokenizer + regex/rule-based; CWE-190/787/416/415/404/134/676)
    sast.py  taint.py         Python AST + bounded inter-procedural taint + custom rule executor
    sast_multilang.py         JS/TS, Go, Java, and fallback C/C++ deterministic analyzers
    secrets.py                Provider + entropy + custom rules + git history scanner + strict redaction
    iac.py                    Terraform + S3 graph checks, K8s PSS/RBAC, Dockerfile, CloudFormation
    sca.py                    Lockfile parsers, offline OSV matcher, bundled snapshot, import reachability, CycloneDX/SPDX SBOM
    dast.py                   Code-to-API route discovery + safe non-destructive localhost probes
    iast.py                   Test-only sys.addaudithook runtime sensor (production-blocked)
    pentest.py                HMAC-signed scope, OWASP WSTG plan, manual ledger, targeted retest

benchmarks/cpp/               Reproducible C/C++ SAST benchmark harness
  fetch_corpus.py             Built-in synthetic suite (208 Juliet-modeled template pairs + 12 CVE-inspired patterns) OR `--from-juliet-dir` (400 upstream NIST Juliet 1.3 pairs)
  eval_cpp.py  RESULTS.md     Recall, FPR, Precision, F1, latency/throughput & honest limitations
  UPSTREAM_JULIET_RESULTS.md  Results from real upstream NIST SARD Juliet C/C++ 1.3 (400 pairs / 800 files)

codereview/                   Optional companion: 7-stage multi-model PR reviewer (`python3 -m codereview`)
  cli.py  reviewer.py         review (--purpleguard) / security-* / list-models / self-check / golden
  purpleguard_bridge.py       Maps PurpleGuard findings to verified D5 ContractFindings
  findings.py  verdict.py     Canonical finding schema, line-shift-stable fingerprints, verdict rules
  protocol.py  security.py    Stage-5 evidence gate, FR-11 escalation scan, prompt-injection defense
  providers/                  Muse, Gemini, Claude, Ergo, Kimi, generic OpenAI-compatible

templates/gitlab/             Turnkey GitLab CI SAST MR gate (`purpleguard-sast.gitlab-ci.yml`)
action.yml  .github/          Composite GitHub Action + PR test/benchmark/SARIF workflow
standard/ protocol/ schemas/  Review principles P1-P15, dimensions D1-D14, JSON Schemas
languages/                    13 language packs, 95 rules
golden/                       26-case golden benchmark suite (FR-15)
adapters/                     MCP server, agent skill, prompt bundle, CI & MR comment wrappers
docs/                         TRACEABILITY.md + purpleguard/ (DESIGN.md, REQUIREMENTS.md) + SVG diagrams
tests/                        202+ unittest suites + C/C++ & Python regression fixtures
```
