"""CI policy gate with deterministic exit codes."""

from __future__ import annotations

from dataclasses import dataclass

from purpleguard.models import Finding, Severity

EXIT_PASS = 0
EXIT_POLICY_VIOLATION = 1
EXIT_CONFIG_OR_GUARDRAIL_ERROR = 2
EXIT_INTERNAL_ERROR = 3


@dataclass(frozen=True)
class GatePolicy:
    fail_on_severity: Severity = Severity.HIGH
    min_risk_score: float | None = None


@dataclass(frozen=True)
class GateResult:
    passed: bool
    exit_code: int
    violating_findings: list[Finding]
    summary: str


def evaluate_gate(active_findings: list[Finding], policy: GatePolicy) -> GateResult:
    """Evaluate active (non-baselined) findings against the configured CI gate."""
    violating: list[Finding] = []
    for finding in active_findings:
        if finding.baseline_state != "new":
            continue
        severity_hit = finding.severity.rank >= policy.fail_on_severity.rank
        score_hit = (
            policy.min_risk_score is not None and finding.risk_score >= policy.min_risk_score
        )
        if severity_hit or score_hit:
            violating.append(finding)

    if violating:
        return GateResult(
            passed=False,
            exit_code=EXIT_POLICY_VIOLATION,
            violating_findings=violating,
            summary=(
                f"CI gate FAILED: {len(violating)} active finding(s) exceeded threshold "
                f"(severity >= {policy.fail_on_severity.value}"
                + (
                    f" or risk_score >= {policy.min_risk_score}"
                    if policy.min_risk_score is not None
                    else ""
                )
                + ")."
            ),
        )

    return GateResult(
        passed=True,
        exit_code=EXIT_PASS,
        violating_findings=[],
        summary="CI gate PASSED: no policy-violating active findings.",
    )
