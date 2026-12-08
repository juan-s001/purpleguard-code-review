# PurpleGuard — Requirements Specification

## 1. Purpose & Scope

This specification defines the functional, security, and non-functional requirements for **PurpleGuard**, a local-first unified application security CLI combining seven security engines (SAST, SCA, Secrets, IaC, DAST, IAST, Pentest) under one finding model, one correlation engine, one baseline, and one CI gate.

Requirements use RFC 2119 keywords (`MUST`, `MUST NOT`, `SHOULD`, `MAY`) and are tagged with their target delivery phase (`P0`–`P5`).

---

## 2. Core CLI & Configuration (`REQ-CLI`)

- **REQ-CLI-001 (P0)**: The tool MUST expose a single CLI entrypoint named `purpleguard`.
- **REQ-CLI-002 (P0)**: `purpleguard scan <target>` MUST execute all enabled engines applicable to the target and produce a unified report.
- **REQ-CLI-003 (P0)**: Users MUST be able to select or exclude individual engines via CLI flags (e.g., `--engines sast,secrets`) or configuration file (`purpleguard.toml` / `purpleguard.yaml`).
- **REQ-CLI-004 (P0)**: `purpleguard` MUST support machine-readable output formats (JSON, SARIF 2.1.0) and human-readable formats (Terminal table, Markdown).
- **REQ-CLI-005 (P0)**: `purpleguard` MUST respect `.gitignore` and `.purpleguardignore` when discovering files.
- **REQ-CLI-006 (P0)**: `purpleguard engines` MUST list all seven engines along with their implementation status (`ready` or `stub`) and supported capabilities.
- **REQ-CLI-007 (P0)**: Unimplemented engine stubs MUST NOT emit synthetic, placeholder, or fake findings.

---

## 3. Non-Negotiable Guardrails (`REQ-GRD`)

- **REQ-GRD-001 (P0)**: PurpleGuard MUST operate local-first and MUST NOT upload source code, findings, SBOMs, or telemetry to any external cloud service.
- **REQ-GRD-002 (P0)**: PurpleGuard MUST NOT use an LLM as a vulnerability detector. All detections MUST be deterministic and reproducible across identical inputs.
- **REQ-GRD-003 (P0)**: PurpleGuard MUST NOT automatically modify source code (no auto-fix) or dependency manifests/lockfiles (no auto-bump).
- **REQ-GRD-004 (P0)**: Detected secrets MUST NEVER be printed in full to stdout, stderr, log files, JSON/SARIF/Markdown reports, baseline files, or error tracebacks.
- **REQ-GRD-005 (P3)**: The Pentest engine MUST NOT execute any test or probe without a valid, unexpired, cryptographically signed scope file.
- **REQ-GRD-006 (P3)**: A DAST miss (failure to reproduce a vulnerability at runtime) MUST NEVER delete, suppress, or reduce the severity/confidence of a SAST finding.
- **REQ-GRD-007 (P3)**: DAST MUST restrict targets to loopback/localhost addresses by default and MUST reject non-local targets unless explicitly allowlisted by user configuration.
- **REQ-GRD-008 (P4)**: IAST MUST NOT activate in production environments and MUST enforce an explicit test-mode opt-in plus production-environment refusal checks.

---

## 4. Unified Finding Model & Correlation (`REQ-FND`)

- **REQ-FND-001 (P0)**: Every engine MUST emit findings conforming to a single canonical `Finding` schema containing: `id`, `fingerprint`, `title`, `rule_id`, `cwe`, `engines`, `status`, `severity`, `confidence`, `risk_score`, `location`, `evidence`, and `remediation`.
- **REQ-FND-002 (P0)**: Every finding MUST be assigned a severity (`critical`, `high`, `medium`, `low`, `info`) and a calibrated confidence score in `[0.0, 1.0]`.
- **REQ-FND-003 (P0)**: Findings MUST be ranked deterministically by `risk_score = severity_weight × confidence`.
- **REQ-FND-004 (P0)**: When two or more engines independently detect the same underlying flaw (matching correlation key and vulnerability class), PurpleGuard MUST merge them into a single finding with `status = "confirmed"`, combined `evidence`, and upgraded confidence.
- **REQ-FND-005 (P0)**: Merging findings MUST NOT lose provenance; all contributing engine IDs and evidence blocks MUST be preserved.
- **REQ-FND-006 (P0)**: Fingerprints MUST be stable across minor unrelated edits in the same file (e.g., adding comments elsewhere in the file SHOULD NOT invalidate unrelated finding fingerprints).

---

## 5. Baseline & CI Gate (`REQ-GATE`)

- **REQ-GATE-001 (P0)**: `purpleguard baseline create` MUST generate a single baseline file capturing fingerprints of current findings across all engines.
- **REQ-GATE-002 (P0)**: `purpleguard scan --baseline <path>` MUST classify findings as `new`, `baselined`, or `resolved`.
- **REQ-GATE-003 (P0)**: Baseline entries MUST support optional `reason`, `owner`, and `expires_at` metadata; expired entries MUST be treated as active findings.
- **REQ-GATE-004 (P0)**: CI gate policies MUST evaluate only active (non-baselined or expired-baseline) findings against configurable severity and/or `risk_score` thresholds.
- **REQ-GATE-005 (P0)**: CLI exit codes MUST be deterministic: `0` (pass), `1` (policy violation), `2` (config/scope/guardrail error), `3` (internal error).

---

## 6. Engine Requirements

### 6.1 SAST Engine (`REQ-SAST`)
- **REQ-SAST-001 (P0)**: SAST MUST detect at least 12 core CWE classes (including SQL injection, XSS, path traversal, command injection, insecure deserialization, and weak cryptography).
- **REQ-SAST-002 (P0)**: Each SAST rule MUST be backed by a labeled positive/negative test corpus and verified for precision and recall in automated tests.
- **REQ-SAST-003 (P1.5)**: SAST MUST support bounded inter-procedural taint analysis across function call boundaries.
- **REQ-SAST-004 (P1.5)**: Inter-procedural taint analysis MUST enforce configurable bounds on call depth, visited nodes, and per-file timeout to prevent path explosion.

### 6.2 Secrets Engine (`REQ-SEC`)
- **REQ-SEC-001 (P1)**: Secrets MUST detect leaked API keys, cloud credentials, private keys, and auth tokens across source and config files.
- **REQ-SEC-002 (P1)**: Secrets MUST combine pattern matching with entropy/format validation and contextual allowlists to minimize false positives on test fixtures and placeholders.
- **REQ-SEC-003 (P1)**: Every secret finding MUST include `rotate_first = true` remediation guidance.
- **REQ-SEC-004 (P1)**: Secret baselines MUST store only irreversible hashed fingerprints, never raw or trivially reversible secret values.

### 6.3 IaC Engine (`REQ-IAC`)
- **REQ-IAC-001 (P1)**: IaC MUST analyze Terraform, CloudFormation, Kubernetes manifests, and Dockerfiles for security misconfigurations.
- **REQ-IAC-002 (P1)**: IaC findings MUST include both file/line location and logical resource identifier (e.g., Terraform resource address or K8s kind/name) to support cross-engine correlation.
- **REQ-IAC-003 (P1)**: IaC rules MUST cover high-impact misconfigurations (public storage exposure, overly permissive IAM/RBAC, privileged containers, root users, unencrypted storage, exposed secrets in build args/env).

### 6.4 SCA Engine (`REQ-SCA`)
- **REQ-SCA-001 (P2)**: SCA MUST parse standard ecosystem lockfiles and resolve direct and transitive dependencies.
- **REQ-SCA-002 (P2)**: SCA MUST generate an SBOM in CycloneDX and/or SPDX format locally.
- **REQ-SCA-003 (P2)**: SCA MUST match dependencies against a locally cached advisory database (e.g., OSV) and MUST support fully offline scans when the local cache is present.
- **REQ-SCA-004 (P2)**: SCA MUST report fixed version recommendations without automatically modifying lockfiles or manifests.

### 6.5 DAST Engine (`REQ-DAST`)
- **REQ-DAST-001 (P3)**: DAST MUST execute only safe, non-destructive probes by default (no data deletion, state-corrupting mutations, or denial-of-service payloads).
- **REQ-DAST-002 (P3)**: DAST MUST enforce configurable request rate limits and total probe budgets.
- **REQ-DAST-003 (P3)**: DAST findings MUST record target endpoint, HTTP method, parameter, and safe evidence summary to enable correlation with SAST findings.

### 6.6 Pentest Engine (`REQ-PENTEST`)
- **REQ-PENTEST-001 (P3)**: Pentest MUST operate in assisted mode with explicit human confirmation checkpoints before active test steps.
- **REQ-PENTEST-002 (P3)**: Pentest MUST verify the cryptographic signature, target boundaries, allowed methods, and expiration timestamp of the scope file before running.
- **REQ-PENTEST-003 (P3)**: Pentest MUST support generating structured engagement reports and running targeted retests against previously reported findings.

### 6.7 IAST Engine (`REQ-IAST`)
- **REQ-IAST-001 (P4)**: IAST MUST collect runtime vulnerability observations during automated test suite execution and map them back to source file, line, and symbol.
- **REQ-IAST-002 (P4)**: IAST MUST abort initialization if production environment indicators are detected or if the explicit test-mode opt-in is absent.
- **REQ-IAST-003 (P4)**: IAST findings MUST correlate with SAST findings on matching `(file, symbol/line, CWE)` to produce confirmed findings.

---

## 7. Non-Functional Requirements (`REQ-NFR`)

- **REQ-NFR-001 (P0)**: Scans MUST be deterministic—running the same version of PurpleGuard on the same inputs MUST yield identical findings, fingerprints, scores, and exit codes.
- **REQ-NFR-002 (P0)**: Failure of a single engine MUST NOT crash the entire CLI; partial failures MUST be reported explicitly and reflected in exit code `3`.
- **REQ-NFR-003 (P0)**: All core engines and guardrails MUST have automated unit and integration test coverage, including explicit negative tests for every guardrail invariant.
- **REQ-NFR-004 (P1+)**: Static scans (SAST + Secrets + IaC) SHOULD complete in under 5 seconds on a typical 50k-LOC repository on local developer hardware.
