"""External SARIF 2.1.0 importer for unifying Semgrep, Gitleaks, Checkov, Trivy, and CodeQL into PurpleGuard."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any

from purpleguard.guardrails import GuardrailViolation
from purpleguard.models import (
    Evidence,
    Finding,
    Location,
    Remediation,
    Severity,
    compute_fingerprint,
)

_CWE_RE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)
_LEVEL_TO_SEVERITY = {
    "error": Severity.HIGH,
    "warning": Severity.MEDIUM,
    "note": Severity.LOW,
    "none": Severity.INFO,
}


def _extract_cwes(rule_meta: dict[str, Any], result: dict[str, Any], message: str) -> list[str]:
    cwes: list[str] = []
    sources: list[str] = [message, str(result.get("ruleId", ""))]

    for props in (rule_meta.get("properties") or {}, result.get("properties") or {}):
        if isinstance(props, dict):
            for tag in props.get("tags", []) or []:
                sources.append(str(tag))
            for c in props.get("cwe", []) or []:
                sources.append(str(c))

    for text in sources:
        for match in _CWE_RE.findall(text):
            norm = match.upper()
            if norm not in cwes:
                cwes.append(norm)
    return cwes


def import_sarif_findings(sarif_path: Path) -> list[Finding]:
    """Load an external SARIF 2.1.0 file and normalize its results into PurpleGuard Findings."""
    if not sarif_path.is_file():
        raise GuardrailViolation(f"SARIF file not found: {sarif_path}")
    try:
        data = json.loads(sarif_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise GuardrailViolation(f"Invalid SARIF file {sarif_path}: {exc}") from exc

    if not isinstance(data, dict) or not isinstance(data.get("runs"), list):
        raise GuardrailViolation(f"Unsupported SARIF structure in {sarif_path}")

    findings: list[Finding] = []
    for run in data["runs"]:
        if not isinstance(run, dict):
            continue
        driver = ((run.get("tool") or {}).get("driver") or {})
        tool_name = str(driver.get("name") or "external").strip()
        engine_id = f"ext:{re.sub(r'[^a-z0-9_-]+', '-', tool_name.lower()).strip('-') or 'sarif'}"

        rules_by_id: dict[str, dict[str, Any]] = {}
        for r in driver.get("rules", []) or []:
            if isinstance(r, dict) and r.get("id"):
                rules_by_id[str(r["id"])] = r

        for res in run.get("results", []) or []:
            if not isinstance(res, dict):
                continue
            rule_id = str(res.get("ruleId") or "external.rule")
            rule_meta = rules_by_id.get(rule_id, {})
            message = str((res.get("message") or {}).get("text") or rule_id).strip()
            title = str(
                (rule_meta.get("shortDescription") or {}).get("text")
                or rule_meta.get("name")
                or message.splitlines()[0][:120]
            )
            level = str(res.get("level") or "warning").lower()
            severity = _LEVEL_TO_SEVERITY.get(level, Severity.MEDIUM)

            # Extract primary physical location
            locs = res.get("locations") or []
            rel_path: str | None = None
            start_line: int | None = None
            end_line: int | None = None
            if locs and isinstance(locs[0], dict):
                phys = locs[0].get("physicalLocation") or {}
                uri = (phys.get("artifactLocation") or {}).get("uri")
                if uri:
                    rel_path = str(uri).lstrip("./")
                region = phys.get("region") or {}
                if region.get("startLine") is not None:
                    start_line = int(region["startLine"])
                    end_line = int(region.get("endLine", start_line))

            cwes = _extract_cwes(rule_meta, res, message)
            help_text = str((rule_meta.get("help") or {}).get("text") or f"Review and remediate finding reported by {tool_name}.")
            anchor = f"{start_line or 0}|{message[:80]}"
            fp = compute_fingerprint(f"{engine_id}.{rule_id}", rel_path, anchor)

            findings.append(
                Finding(
                    rule_id=f"{engine_id}.{rule_id}",
                    title=title,
                    cwe=cwes,
                    engines=[engine_id],
                    severity=severity,
                    confidence=0.85,
                    location=Location(
                        kind="source",
                        path=rel_path,
                        start_line=start_line,
                        end_line=end_line,
                    ),
                    evidence=[
                        Evidence(
                            engine=engine_id,
                            summary=f"[{tool_name}] {message}",
                        )
                    ],
                    remediation=Remediation(summary=help_text, rotate_first="secret" in rule_id.lower()),
                    fingerprint=fp,
                )
            )

    return findings
