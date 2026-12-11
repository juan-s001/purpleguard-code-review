"""Output reporters: Terminal, JSON, SARIF 2.1.0, and Markdown."""

from __future__ import annotations

import json
from typing import Any

from purpleguard import __version__
from purpleguard.baseline import BaselineResult
from purpleguard.engines.registry import ScanReport
from purpleguard.gate import GateResult
from purpleguard.models import Severity

_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def format_terminal(
    report: ScanReport,
    gate: GateResult,
    baseline: BaselineResult | None = None,
) -> str:
    lines: list[str] = [
        f"PurpleGuard v{__version__} — Scan Target: {report.target}",
        f"Engines: {', '.join(report.engines_executed)}",
        "",
    ]

    if not report.findings:
        lines.append("No findings detected.")
    else:
        for idx, f in enumerate(report.findings, start=1):
            loc = f.location.path or f.location.endpoint or "<target>"
            if f.location.start_line:
                loc = f"{loc}:{f.location.start_line}"
            engines_str = "+".join(f.engines)
            status_tag = f.status.value.upper()
            base_tag = f" [{f.baseline_state}]" if baseline is not None else ""
            rotate_tag = " [ROTATE-FIRST]" if f.remediation.rotate_first else ""
            lines.append(
                f"{idx}. [{f.severity.value.upper()} | score={f.risk_score:.2f} | {status_tag}{base_tag}]{rotate_tag} "
                f"{f.title} ({f.rule_id}, engines={engines_str})"
            )
            lines.append(f"   Location: {loc}")
            if f.cwe:
                lines.append(f"   CWE: {', '.join(f.cwe)}")
            for ev in f.evidence:
                lines.append(f"   Evidence ({ev.engine}): {ev.summary}")
                if ev.snippet:
                    lines.append(f"     > {ev.snippet}")
            lines.append(f"   Remediation: {f.remediation.summary}")
            lines.append("")

    if baseline is not None:
        lines.append(
            f"Baseline summary: {len(baseline.new_findings)} new, "
            f"{len(baseline.baselined_findings)} baselined, "
            f"{len(baseline.resolved_fingerprints)} resolved"
            + (
                f", {len(baseline.expired_fingerprints)} expired"
                if baseline.expired_fingerprints
                else ""
            )
        )

    if report.errors:
        lines.append(f"Engine errors ({len(report.errors)}):")
        for err in report.errors:
            lines.append(f"  - {err}")

    lines.append(gate.summary)
    return "\n".join(lines) + "\n"


def format_json(
    report: ScanReport,
    gate: GateResult,
    baseline: BaselineResult | None = None,
) -> str:
    payload: dict[str, Any] = {
        "tool": "purpleguard",
        "version": __version__,
        "target": report.target,
        "engines_executed": report.engines_executed,
        "engine_status": {
            r.engine_id: {"status": r.status.value, "notes": r.notes, "errors": r.errors}
            for r in report.engine_results
        },
        "summary": {
            "total_findings": len(report.findings),
            "active_findings": sum(1 for f in report.findings if f.baseline_state == "new"),
            "confirmed_findings": sum(1 for f in report.findings if f.status.value == "confirmed"),
            "gate_passed": gate.passed,
            "exit_code": gate.exit_code,
            "gate_summary": gate.summary,
        },
        "findings": [f.to_dict() for f in report.findings],
        "errors": report.errors,
    }
    if baseline is not None:
        payload["baseline"] = {
            "new": len(baseline.new_findings),
            "baselined": len(baseline.baselined_findings),
            "resolved_fingerprints": baseline.resolved_fingerprints,
            "expired_fingerprints": baseline.expired_fingerprints,
        }
    return json.dumps(payload, indent=2) + "\n"


def format_sarif(report: ScanReport) -> str:
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in report.findings:
        if f.rule_id not in rules_by_id:
            rules_by_id[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "help": {"text": f.remediation.summary},
                "properties": {"tags": f.cwe},
            }

        physical_location: dict[str, Any] = {
            "artifactLocation": {"uri": f.location.path or report.target},
        }
        if f.location.start_line is not None:
            physical_location["region"] = {
                "startLine": f.location.start_line,
                "endLine": f.location.end_line or f.location.start_line,
            }

        result_obj: dict[str, Any] = {
            "ruleId": f.rule_id,
            "level": _SARIF_LEVEL[f.severity],
            "message": {
                "text": f"{f.title} (severity={f.severity.value}, confidence={f.confidence}, status={f.status.value})"
            },
            "partialFingerprints": {"primaryLocationLineHash": f.fingerprint},
            "locations": [{"physicalLocation": physical_location}],
            "properties": {
                "id": f.id,
                "engines": f.engines,
                "cwe": f.cwe,
                "confidence": f.confidence,
                "risk_score": f.risk_score,
                "status": f.status.value,
                "baseline_state": f.baseline_state,
                "rotate_first": f.remediation.rotate_first,
            },
        }

        # Populate SARIF 2.1.0 codeFlows when multi-step Evidence traces are present
        code_flows: list[dict[str, Any]] = []
        for ev in f.evidence:
            if not ev.trace:
                continue
            thread_locs: list[dict[str, Any]] = []
            for step in ev.trace:
                step_uri = str(step.get("path") or f.location.path or report.target)
                step_line = int(step.get("line") or f.location.start_line or 1)
                step_msg = str(step.get("message") or ev.summary)
                thread_locs.append(
                    {
                        "location": {
                            "physicalLocation": {
                                "artifactLocation": {"uri": step_uri},
                                "region": {"startLine": step_line},
                            },
                            "message": {"text": step_msg},
                        }
                    }
                )
            if thread_locs:
                code_flows.append({"threadFlows": [{"locations": thread_locs}]})
        if code_flows:
            result_obj["codeFlows"] = code_flows

        results.append(result_obj)

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "PurpleGuard",
                        "version": __version__,
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"


def format_markdown(
    report: ScanReport,
    gate: GateResult,
    baseline: BaselineResult | None = None,
) -> str:
    lines: list[str] = [
        f"# PurpleGuard Security Report",
        "",
        f"- **Target**: `{report.target}`",
        f"- **Engines**: `{', '.join(report.engines_executed)}`",
        f"- **Gate**: {gate.summary}",
        "",
    ]

    if not report.findings:
        lines.append("_No findings detected._")
    else:
        lines.append("| Severity | Score | Status | Engines | Rule | Location | Title |")
        lines.append("|---|---:|---|---|---|---|---|")
        for f in report.findings:
            loc = f.location.path or f.location.endpoint or "-"
            if f.location.start_line:
                loc = f"{loc}:{f.location.start_line}"
            lines.append(
                f"| `{f.severity.value}` | {f.risk_score:.2f} | `{f.status.value}` | "
                f"`{'+'.join(f.engines)}` | `{f.rule_id}` | `{loc}` | {f.title} |"
            )

    if baseline is not None:
        lines.append("")
        lines.append(
            f"**Baseline**: {len(baseline.new_findings)} new, "
            f"{len(baseline.baselined_findings)} baselined, "
            f"{len(baseline.resolved_fingerprints)} resolved."
        )

    return "\n".join(lines) + "\n"
