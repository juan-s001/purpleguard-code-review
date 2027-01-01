"""Bridge between PurpleGuard deterministic security engines and code-review findings."""

from __future__ import annotations

from pathlib import Path
import tempfile
from typing import Sequence

from purpleguard.engines.registry import run_scan
from purpleguard.models import Finding as PGFinding, Severity as PGSeverity

from .findings import Finding as ContractFinding, make_finding
from .inputs import CodeFile

_SEVERITY_MAP: dict[PGSeverity, tuple[str, list[str]]] = {
    PGSeverity.CRITICAL: ("Blocker", ["blocking", "security"]),
    PGSeverity.HIGH: ("Major", ["blocking", "security"]),
    PGSeverity.MEDIUM: ("Minor", ["non-blocking", "security"]),
    PGSeverity.LOW: ("Nit", ["non-blocking", "security"]),
    PGSeverity.INFO: ("Nit", ["non-blocking", "security"]),
}


def _confidence_bucket(score: float) -> str:
    if score >= 0.85:
        return "high"
    if score >= 0.60:
        return "medium"
    return "low"


def _safe_rel_path(raw_path: str) -> Path:
    """Normalize a CodeFile path into a safe relative path for temp staging."""
    p = Path(raw_path)
    parts = [
        part
        for part in p.parts
        if part not in (p.anchor, p.drive, "/", "\\", "..", ".", "")
        and not (len(part) == 2 and part[1] == ":" and part[0].isalpha())
        and not (len(part) == 3 and part[1] == ":" and part[2] in ("/", "\\") and part[0].isalpha())
    ]
    return Path(*parts) if parts else Path("input.txt")


def to_contract_finding(
    pg: PGFinding,
    path_lookup: dict[str, str] | None = None,
) -> ContractFinding:
    """Convert a PurpleGuard Finding into a code-review ContractFinding (D5 Security)."""
    severity, decoration = _SEVERITY_MAP[pg.severity]
    rel = pg.location.path or "<target>"
    orig_path = (path_lookup or {}).get(rel, rel)

    loc: dict = {"file": orig_path}
    if pg.location.start_line is not None:
        loc["start"] = pg.location.start_line
        loc["end"] = pg.location.end_line or pg.location.start_line

    snippets = [ev.snippet for ev in pg.evidence if ev.snippet]
    evidence_text = snippets[0] if snippets else pg.evidence[0].summary if pg.evidence else pg.title

    cwe_tag = f" ({', '.join(pg.cwe)})" if pg.cwe else ""
    engines_tag = "+".join(pg.engines)
    status_tag = " [CONFIRMED]" if pg.status.value == "confirmed" else ""
    explanation = (
        f"[PurpleGuard/{engines_tag}{status_tag}] {pg.title}{cwe_tag}: "
        + " ".join(ev.summary for ev in pg.evidence)
    )

    suggestion = pg.remediation.summary
    if pg.remediation.rotate_first:
        suggestion = f"[ROTATE-FIRST] {suggestion}"

    return make_finding(
        label="issue",
        decoration=decoration,
        severity=severity,
        dimension="D5",
        location=[loc],
        evidence=evidence_text,
        explanation=explanation,
        suggestion=suggestion,
        confidence=_confidence_bucket(pg.confidence),
        rule=f"purpleguard.{pg.rule_id}",
        verified=True,
        status="open",
        enclosing_symbol=pg.location.symbol or "",
    )


def run_purpleguard_on_codefiles(
    files: Sequence[CodeFile],
    engines: list[str] | None = None,
) -> list[ContractFinding]:
    """Run PurpleGuard deterministically on CodeFile objects and return ContractFindings."""
    if not files:
        return []

    path_lookup: dict[str, str] = {}
    with tempfile.TemporaryDirectory(prefix="pg_cr_") as tmp:
        root = Path(tmp)
        for cf in files:
            safe_rel = _safe_rel_path(cf.path)
            dest = root / safe_rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(cf.content, encoding="utf-8")
            path_lookup[safe_rel.as_posix()] = cf.path

        report = run_scan(
            target=root,
            selected_engines=engines or ["sast", "secrets", "iac", "sca"],
        )

    return [to_contract_finding(f, path_lookup=path_lookup) for f in report.findings]
