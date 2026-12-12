"""Shared verdict translation for the adapters (thin layer only).

Feature-spec verdicts (Requirements / Design):
  APPROVE, APPROVE_WITH_COMMENTS, REQUEST_CHANGES, NEEDS_HUMAN, INCONCLUSIVE
CLI exit codes: 0 APPROVE/APPROVE_WITH_COMMENTS, 10 REQUEST_CHANGES,
11 NEEDS_HUMAN, 12 INCONCLUSIVE, 1 tool error.

This module DELEGATES to the core — it holds no verdict logic of its
own:
  * ``codereview.verdict.compute_verdict`` returns ``(verdict, trace)``
    and is the single verdict authority. Adapters call it and use the
    trace it returns.
  * ``codereview.verdict.exit_code_for`` maps verdicts to exit codes.
  * ``codereview.protocol.build_report`` assembles the canonical
    report dict; ``codereview.findings`` owns validation/dedupe.

A small fallback implementing the Design rule is kept ONLY for the
case where the core module is absent (e.g. adapters copied out of the
repo without codereview/). It mirrors ``codereview/verdict.py`` exactly,
including profile coverage thresholds (0.7 strict/standard, 0.5 lenient)
and rule 4 (a lone open Major in lenient yields APPROVE_WITH_COMMENTS).

``translate_cli_result`` exists for one legacy case: v0.1 CLI JSON
(Critical/High/Medium/Low/Info, "Request changes" etc.). The current
CLI already emits the canonical v1 report, which passes through
unchanged. Severity mapping (v0.1 -> feature spec):
  Critical -> Blocker, High -> Major, Medium -> Minor,
  Low -> Nit, Info -> Nit (label "thought").
"""

from __future__ import annotations

FEATURE_VERDICTS = (
    "APPROVE",
    "APPROVE_WITH_COMMENTS",
    "REQUEST_CHANGES",
    "NEEDS_HUMAN",
    "INCONCLUSIVE",
)

EXIT_CODES = {
    "APPROVE": 0,
    "APPROVE_WITH_COMMENTS": 0,
    "REQUEST_CHANGES": 10,
    "NEEDS_HUMAN": 11,
    "INCONCLUSIVE": 12,
}

SEVERITY_MAP_V01_TO_FEATURE = {
    "Critical": "Blocker",
    "High": "Major",
    "Medium": "Minor",
    "Low": "Nit",
    "Info": "Nit",
}

VERDICT_MAP_V01_TO_FEATURE = {
    "Request changes": "REQUEST_CHANGES",
    "Approve with comments": "APPROVE_WITH_COMMENTS",
    "Approve": "APPROVE",
}


def _core_verdict_fn():
    try:
        from codereview.verdict import compute_verdict
        return compute_verdict
    except Exception:
        return None


def compute_verdict_with_trace(findings, profile="strict", coverage=1.0,
                               escalation_touched=False):
    """Return (verdict, trace_lines), delegating to the core when present."""
    core = _core_verdict_fn()
    if core is not None:
        verdict, trace = core(findings, profile=profile, coverage=coverage,
                              escalation_touched=escalation_touched)
        return verdict, list(trace)
    return _fallback_verdict_with_trace(findings, profile, coverage, escalation_touched)


def compute_verdict(findings, profile="strict", coverage=1.0, escalation_touched=False):
    """Apply the verdict rule (first matching rule wins). Delegates to core."""
    verdict, _ = compute_verdict_with_trace(findings, profile, coverage, escalation_touched)
    return verdict


def _fallback_verdict_with_trace(findings, profile, coverage, escalation_touched):
    """Design rule, mirroring the core exactly. Only used if the core is absent."""
    open_findings = [f for f in findings if _status(f) == "open"]
    trace = [f"open findings: {len(open_findings)}; profile={profile}; "
             f"coverage={coverage:.2f}; escalation_touched={escalation_touched}"]
    blockers = [f for f in open_findings if _sev(f) == "Blocker"]
    if blockers:
        trace.append("rule 1: open Blocker(s) -> REQUEST_CHANGES")
        return "REQUEST_CHANGES", trace
    majors = [f for f in open_findings if _sev(f) == "Major"]
    if profile in ("strict", "standard") and majors:
        trace.append("rule 1: open Major(s) block in profile -> REQUEST_CHANGES")
        return "REQUEST_CHANGES", trace
    min_coverage = {"strict": 0.7, "standard": 0.7, "lenient": 0.5}.get(profile, 0.7)
    if coverage is not None and coverage < min_coverage:
        trace.append("rule 2: coverage below minimum -> INCONCLUSIVE")
        return "INCONCLUSIVE", trace
    if escalation_touched:
        trace.append("rule 3: escalation area touched -> NEEDS_HUMAN")
        return "NEEDS_HUMAN", trace
    rest = [
        f for f in open_findings
        if _sev(f) in ("Minor", "Nit", "Question")
        or (profile == "lenient" and _sev(f) == "Major")
    ]
    if rest:
        trace.append("rule 4: only non-blocking findings remain -> APPROVE_WITH_COMMENTS")
        return "APPROVE_WITH_COMMENTS", trace
    trace.append("rule 5: no open findings above praise -> APPROVE")
    return "APPROVE", trace


def _sev(f):
    return f.severity if hasattr(f, "severity") else f.get("severity")


def _status(f):
    return f.status if hasattr(f, "status") else f.get("status", "open")


def verdict_rule_trace(findings, profile="strict", coverage=1.0, escalation_touched=False):
    """Human-readable trace dict for reports (verdict + core trace lines)."""
    verdict, trace = compute_verdict_with_trace(findings, profile, coverage, escalation_touched)
    return {"verdict": verdict, "trace": trace, "profile": profile,
            "coverage": coverage, "escalation_touched": escalation_touched}


def exit_code_for_verdict(verdict):
    """Feature exit code for a verdict; 1 for anything unrecognised (tool error)."""
    try:
        from codereview.verdict import exit_code_for
        return exit_code_for(verdict)
    except Exception:
        return EXIT_CODES.get(verdict, 1)


def is_canonical_report(data):
    """True when data is already a v1 canonical report (verdict is an object)."""
    verdict = data.get("verdict") if isinstance(data, dict) else None
    return isinstance(verdict, dict) and "verdict" in verdict


def translate_cli_result(cli_json):
    """Normalise CLI JSON output to the canonical v1 report shape.

    Current CLI output already is a canonical report (verdict is an
    object, findings carry fingerprints) — it passes through unchanged.
    Legacy v0.1 output (verdict a string, findings with file/line/title/
    fix) is translated into the canonical shape. NOTE: NEEDS_HUMAN /
    INCONCLUSIVE are not derivable from v0.1 output (no escalation or
    coverage fields); that translation can only yield APPROVE /
    APPROVE_WITH_COMMENTS / REQUEST_CHANGES.
    """
    if is_canonical_report(cli_json):
        return cli_json
    findings = []
    for i, f in enumerate(cli_json.get("findings", [])):
        sev = SEVERITY_MAP_V01_TO_FEATURE.get(f.get("severity", "Medium"), "Minor")
        findings.append({
            "id": f"f-{i + 1:04d}",
            "fingerprint": "",
            "label": "issue" if sev in ("Blocker", "Major", "Minor") else "nit",
            "decoration": ["blocking"] if sev in ("Blocker", "Major") else ["non-blocking"],
            "severity": sev,
            "dimension": _dimension_to_feature(f.get("dimension", "")),
            "location": [{"file": f.get("file", ""), "start": f.get("line"),
                          "end": f.get("line"), "commit": None}],
            "evidence": "",
            "explanation": f.get("explanation", ""),
            "suggestion": f.get("fix", ""),
            "confidence": "medium",
            "rule": f.get("ref", "") or "",
            "verified": False,
            "status": "open",
        })
    verdict, trace = compute_verdict_with_trace(findings, profile="strict",
                                                coverage=1.0, escalation_touched=False)
    return {
        "intent": {"summary": cli_json.get("summary", ""), "missing": False},
        "verdict": {"verdict": verdict, "trace": trace, "escalation_touched": False},
        "findings": findings,
        "dimension_status": {},
        "not_reviewed": [],
        "versions": {"source": "codereview-cli-v0.1-translated"},
        "config_hash": "",
        "usage": {"model": cli_json.get("model", ""), "provider": cli_json.get("provider", ""),
                  "mode": cli_json.get("mode", "thorough")},
        "run_log": [],
        "whats_good": cli_json.get("whats_good", []),
    }


def _dimension_to_feature(dim):
    mapping = {
        "Security": "D5", "Correctness": "D1", "Performance": "D6",
        "Maintainability": "D3", "Tests": "D4",
    }
    return mapping.get(dim, "D1")
