# PurpleGuard Architecture & Design Decisions

This log records every intentional deviation from the original Phase 0
specification in [REQUIREMENTS.md](REQUIREMENTS.md) and [DESIGN.md](DESIGN.md).

## ADR-001: Numeric Confidence (`0.0–1.0`) and `risk_score`
- **Original spec**: Controlled vocabulary (`low`, `medium`, `high`) for finding confidence.
- **Current implementation** (`purpleguard/models.py`): `confidence` is a bounded float in `[0.0, 1.0]`, and `risk_score = round(severity.weight * confidence, 2)`.
- **Rationale**: Allows smooth deterministic correlation boosts when multiple engines agree on the same flaw (`CONFIRMED`) without snapping between coarse buckets, and supports `--min-risk-score` gating and fine-grained ranking.

## ADR-002: Severity-First Default CI Gate (`--fail-on high`)
- **Original spec**: Default CI gate evaluated on `severity × confidence` composite threshold.
- **Current implementation** (`purpleguard/gate.py`): Fails on active findings with `severity.rank >= fail_on_severity.rank` (default: `high`), with an optional `--min-risk-score` threshold.
- **Rationale**: Predictable CI policy semantics — security teams expect `--fail-on high` to fail on every active `HIGH`/`CRITICAL` finding regardless of minor confidence adjustments.

## ADR-003: Distinct Exit Code `3` for Internal Errors
- **Original spec**: Three exit codes (`0` pass, `1` policy violation, `2` config/guardrail error).
- **Current implementation** (`purpleguard/gate.py`): Adds `EXIT_INTERNAL_ERROR = 3`.
- **Rationale**: Lets CI pipelines distinguish an unexpected runtime crash (`3`) from a deliberate guardrail or config refusal (`2`).

## ADR-004: Zero-Dependency TOML Config (`purpleguard.toml`) & `per_file_ignores`
- **Original spec**: YAML configuration and inline suppression comments requiring a written reason.
- **Current implementation** (`purpleguard/config.py`): Uses Python 3.11+ stdlib `tomllib` (zero third-party parser dependency) with rule toggles (`disable`), severity overrides, custom SAST/Secrets rules, and path-scoped `per_file_ignores` globs.
- **Rationale**: Eliminates hand-rolled YAML parsing risks and keeps intentional vulnerable test fixtures (`tests/fixtures/**`) maintainable without peppering fixture files with inline comments. Repository self-scan ignores are explicitly documented in `README.md`.

## ADR-005: Asymmetric OpenSSH Ed25519 Scope Signing Alongside HMAC-SHA256
- **Original spec**: Cryptographically signed pentest scope file (unspecified algorithm).
- **Current implementation** (`purpleguard/guardrails.py`, `purpleguard/engines/pentest.py`): Supports asymmetric `SSH-ED25519` via OpenSSH `ssh-keygen -Y sign/verify` (preferred; CI verifiers hold only `allowed_signers`) alongside backwards-compatible `HMAC-SHA256`, both capped at **1–168 hours** validity and bound to `key_id`.
- **Rationale**: Prevents CI runners or verifiers from holding the signing secret needed to mint new engagement scopes.

## ADR-006: Single Distribution (`purpleguard`), Two CLIs, and Python 3.11–3.13 Policy
- **Decision**: Ship both `purpleguard` (primary deterministic scanner) and `codereview` (optional multi-model PR reviewer companion) in one zero-dependency PyPI distribution (`purpleguard`) with separate exit-code contracts (`0/1/2/3` vs verdict exit codes). Revisit a two-package monorepo split only when either half has 10+ external users requesting the other half's absence.
- **Python & typing policy**: `requires-python = ">=3.11"` (matches stdlib `tomllib` with zero dependencies). Release matrix tests Python `3.11`, `3.12`, and `3.13`. `[tool.mypy]` pins `python_version = "3.12"` to match the primary CI runner.
