# PurpleGuard — System Design Document

## 1. Overview

**PurpleGuard** is a local-first, unified application security CLI (`purpleguard`) that combines defensive (blue-team) and offensive (red-team) security capabilities into a single tool. Instead of operating seven separate scanners with incompatible output schemas, baselines, and CI policies, teams run one CLI and receive:

- **One unified finding model** ranked by `severity × confidence`
- **One cross-engine correlation layer** that merges corroborating alerts into a single confirmed finding
- **One baseline** for tracking accepted or known findings across runs
- **One CI gate** with deterministic exit codes and policy evaluation

### Boundary with Doorkeeper

| System | Responsibility | Scope |
|---|---|---|
| **Doorkeeper** | Guards what AI agents are allowed to do | Tool calls, policies, output scanning, approvals |
| **PurpleGuard** | Guards the software itself | Source code, dependencies, secrets, IaC, running app |

PurpleGuard is completely standalone. Any future integration with Doorkeeper happens strictly through standard output artifacts (JSON/SARIF), never tight runtime coupling.

---

## 2. Design Principles & Non-Negotiable Guardrails

These invariants apply across every engine and phase:

1. **Local-first, zero cloud upload**: All scanning, correlation, baselining, and reporting run locally. No source code, findings, or telemetry leave the machine.
2. **No LLM as a detector**: Every detection rule is deterministic, versioned, and verified against a labeled test corpus.
3. **No auto-fix or auto-bump**: PurpleGuard reports actionable remediation guidance and rotate-first instructions, never silently mutating source code or lockfiles.
4. **Strict secret redaction**: Detected secrets are never printed in full to stdout, stderr, logs, SARIF/JSON reports, or baseline files.
5. **Signed scope required for Pentest**: Assisted pentest workflows refuse to execute without a cryptographically verified scope file defining allowed targets, methods, and expiration.
6. **Asymmetric correlation**: A DAST miss *never* deletes, suppresses, or downgrades a SAST finding. Dynamic confirmation can only increase confidence.
7. **Safe-by-default runtime engines**: DAST targets `localhost` only by default and uses non-destructive probes. IAST runs only in test environments and refuses to initialize in production.
8. **Honest stubs**: Unimplemented engines clearly report stub status and never fabricate findings.

---

## 3. High-Level Architecture

```mermaid
flowchart TD
    CLI["purpleguard CLI"] --> Config["Config & Policy Loader"]
    Config --> Orch["Scan Orchestrator"]

    subgraph Engines["Security Engines (Plugin Interface)"]
        SAST["SAST Engine"]
        Secrets["Secrets Engine"]
        IaC["IaC Engine"]
        SCA["SCA Engine"]
        DAST["DAST Engine"]
        IAST["IAST Engine"]
        Pentest["Pentest Engine"]
    end

    Orch --> SAST
    Orch --> Secrets
    Orch --> IaC
    Orch --> SCA
    Orch --> DAST
    Orch --> IAST
    Orch --> Pentest

    SAST --> Norm["Finding Normalizer & Redactor"]
    Secrets --> Norm
    IaC --> Norm
    SCA --> Norm
    DAST --> Norm
    IAST --> Norm
    Pentest --> Norm

    Norm --> Corr["Correlation & Deduplication Engine"]
    Corr --> Rank["Scoring Engine (Severity x Confidence)"]
    Rank --> Base["Baseline Filter"]
    Base --> Gate["CI Policy Gate"]
    Gate --> Out["Reporters (Terminal, JSON, SARIF, Markdown)"]
```

### Core Pipeline Stages

1. **Target Discovery & Scope Validation**
   - Resolves repository files (respecting `.gitignore` and `.purpleguardignore`), container/IaC manifests, dependency lockfiles, or local runtime targets.
   - Enforces guardrails *before* any engine starts (e.g., localhost check for DAST, test-env check for IAST, signature verification for Pentest scope).
2. **Engine Execution**
   - Every engine implements a uniform `Engine` interface:
     - `id() -> EngineId`
     - `status() -> Ready | Stub`
     - `capabilities() -> Capabilities`
     - `run(context: ScanContext) -> EngineResult`
   - Engines run concurrently where safe (all static engines run in parallel; dynamic/runtime engines run in an isolated stage).
3. **Normalization & Redaction**
   - All engine outputs map immediately into the canonical `Finding` schema.
   - A mandatory redaction filter scrubs any matched secret material across snippets, evidence, and metadata before findings reach correlation or disk.
4. **Correlation & Confirmation**
   - Findings from multiple engines are grouped by correlation keys and CWE/vulnerability family.
   - Corroborating evidence merges into one `Confirmed` finding with combined provenance and upgraded confidence.
5. **Ranking, Baselining & CI Gating**
   - Findings are ranked deterministically by `risk_score = severity_weight × confidence`.
   - Baseline matching separates `new`, `existing`, and `resolved` findings.
   - Policy gate evaluates only active (non-baselined, non-expired) findings against configured thresholds and returns deterministic exit codes.

---

## 4. Unified Finding Model

Every engine emits findings conforming to a single canonical schema:

```json
{
  "id": "pg_01J...",
  "fingerprint": "sha256:...",
  "title": "SQL Injection in user lookup",
  "rule_id": "sast.sql-injection.concat",
  "cwe": ["CWE-89"],
  "engines": ["sast", "dast"],
  "status": "confirmed",
  "severity": "high",
  "confidence": 0.95,
  "risk_score": 7.6,
  "location": {
    "kind": "source",
    "path": "src/users/repo.py",
    "start_line": 42,
    "end_line": 45,
    "symbol": "get_user_by_email",
    "resource": null,
    "endpoint": "GET /api/users"
  },
  "evidence": [
    {
      "engine": "sast",
      "summary": "Unsanitized request parameter concatenated into SQL query",
      "snippet": "cursor.execute(\"SELECT * FROM users WHERE email = '\" + email + \"'\")"
    },
    {
      "engine": "dast",
      "summary": "Non-destructive SQL syntax probe triggered database error signature on localhost:8080"
    }
  ],
  "remediation": {
    "summary": "Use parameterized queries instead of string concatenation.",
    "rotate_first": false
  },
  "first_seen": "2026-12-07T19:00:00Z"
}
```

### Severity & Confidence Scoring

- **Severity weights**: `critical = 10.0`, `high = 8.0`, `medium = 5.0`, `low = 2.0`, `info = 0.5`
- **Confidence**: Continuous `[0.0, 1.0]` per engine rule, bounded and calibrated against corpus precision.
- **Risk score**: `severity_weight × confidence`, used for sorting and CI gate prioritization.

---

## 5. Cross-Engine Correlation Design

Correlation prevents alert fatigue when multiple engines detect the same root flaw.

### Correlation Keys

| Engine Pair | Shared Correlation Key |
|---|---|
| SAST + Secrets | `(file_path, overlapping_line_range)` |
| SAST + IAST | `(file_path, line_range or symbol, CWE_family)` |
| SAST + DAST | `(mapped_route/endpoint, parameter, CWE_family)` |
| IaC + Secrets | `(file_path, resource_address or line_range)` |
| SCA + IaC | `(container_image/package_purl, CVE/advisory_id)` |

### Merging Rules

1. **Upgrade on agreement**: When two or more engines produce findings matching on a correlation key and compatible vulnerability class (same CWE or mapped CWE family), merge them into a single finding with `status = "confirmed"`, append all `evidence[]` entries, and compute boosted confidence:
   `confidence_merged = min(1.0, 1 - (1 - c1) * (1 - c2))`
2. **Asymmetric non-suppression**: If DAST or IAST runs against a target and does *not* reproduce a SAST finding, the SAST finding remains untouched with its original severity and confidence.
3. **Stable identity**: A confirmed finding retains a deterministic fingerprint derived from its primary anchor so baselines remain stable even if a second engine later confirms it.

---

## 6. Baseline & CI Gate Design

### Baseline (`.purpleguard-baseline.json`)

- Tracks known findings by stable `fingerprint` (never by line number alone, and never storing raw secret values).
- For Secrets, fingerprints are computed using a keyed or salted hash of `(detector_id, file_path, normalized_secret_digest)` so baselines cannot be reversed to recover leaked tokens.
- Supports optional `reason`, `owner`, and `expires_at` fields. Expired suppressions automatically re-surface as active findings.

### CI Gate & Exit Codes

| Exit Code | Meaning |
|---|---|
| `0` | Scan completed; no policy-violating new findings |
| `1` | Policy violation (e.g., new finding meets or exceeds severity/risk threshold) |
| `2` | Configuration, scope signature, or guardrail error |
| `3` | Internal engine/runtime failure |

---

## 7. Engine Designs

### 7.1 SAST (Phase 0 + Phase 1.5)
- **Phase 0**: AST/pattern-based detection for 12 core CWE rules (SQLi, XSS, path traversal, command injection, insecure deserialization, weak crypto, etc.), verified to 1.000 precision/recall on its benchmark corpus.
- **Phase 1.5**: Bounded inter-procedural taint analysis—tracks source-to-sink dataflow across function boundaries with configurable call-depth and node-visit budgets to guarantee predictable runtime and prevent path explosion.

### 7.2 Secrets (Phase 1)
- High-signal regex patterns paired with entropy checks, structural validators (prefix/checksum verification where applicable), and contextual allowlists (test fixtures, placeholder markers).
- Mandatory redaction wrapper: displays only token type and safe prefix/suffix mask (e.g., `ghp_****...****1234`), never full material.
- Remediation always prioritizes **rotate-first** before git history cleanup.

### 7.3 IaC (Phase 1)
- Static parsers and policy rules for Terraform (`.tf`), CloudFormation (YAML/JSON), Kubernetes manifests, and `Dockerfile`.
- Emits findings anchored to both `(file, line)` and logical `resource` address (e.g., `aws_s3_bucket.public_logs`) to enable downstream correlation.

### 7.4 SCA (Phase 2)
- Parses ecosystem lockfiles (e.g., `package-lock.json`, `poetry.lock`, `requirements.txt`, `Cargo.lock`, `go.sum`) into a normalized dependency graph.
- Generates CycloneDX and SPDX SBOMs locally.
- Matches package versions against a locally cached advisory database (e.g., OSV format) with explicit offline mode support.

### 7.5 DAST (Phase 3)
- Safe, non-destructive HTTP/API probes (headers, auth/CORS checks, reflected XSS/SQLi error signatures, path traversal probes).
- **Localhost-only by default**: Refuses non-loopback targets unless explicitly allowlisted via config/flags.
- Enforces rate limits, request budgets, and read-only probe profiles by default.

### 7.6 Pentest (Phase 3)
- **Assisted, never autonomous**: Guides a human operator through structured reconnaissance, hypothesis tracking, manual verification checkpoints, and targeted retesting.
- Requires a **cryptographically signed scope file** (`scope.sig` + `scope.json`) specifying target hosts, allowed test classes, time window, and signer identity. Refuses execution if signature is invalid, missing, or expired.

### 7.7 IAST (Phase 4)
- Lightweight runtime instrumentation hooks active strictly during automated test execution (unit/integration tests).
- Enforces a **production safety interlock**: checks environment markers (`NODE_ENV=production`, `ENVIRONMENT=prod`, etc.) and requires an explicit opt-in test flag; refuses to attach if production indicators are present.

---

## 8. Corpus Verification & Quality Bar

Every detection rule across static engines must ship with:
1. Positive test cases (true positives that MUST trigger).
2. Negative test cases (safe patterns/sanitized equivalents that MUST NOT trigger).
3. Precision and recall measurements run automatically in CI. Rules that regress below target precision/recall fail the build.

---

## 9. Phased Delivery Plan

| Phase | Scope | Exit Criteria |
|---|---|---|
| **Phase 0** *(Done)* | Core framework, unified finding model, CLI, baseline/gate, SAST (12 CWE rules), honest stubs for 6 engines | 92+ tests passing, 1.000 corpus precision/recall per rule |
| **Phase 1** | Secrets engine + IaC engine (Terraform, CloudFormation, K8s, Dockerfile) | Full redaction guarantees verified; corpus precision/recall targets met |
| **Phase 1.5** | Bounded inter-procedural taint analysis for SAST | Cross-function taint corpus passing within strict time/memory bounds |
| **Phase 2** | SCA engine + SBOM generation (CycloneDX/SPDX) + local advisory DB | Offline-capable lockfile scanning + SBOM validation |
| **Phase 3** | DAST engine (localhost-safe) + Assisted Pentest (signed scope + retest) | Guardrail tests (non-localhost blocked, unsigned scope blocked, asymmetric SAST preservation) |
| **Phase 4** | IAST engine (test-only instrumentation) + SAST/IAST correlation | Production interlock verified; runtime-to-source correlation passing |
| **Phase 5** | Depth: additional languages, frameworks, rules, and correlation fidelity | Expanded multi-language corpus coverage |
