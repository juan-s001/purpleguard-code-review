"""Cross-engine correlation, deduplication, and deterministic ranking."""

from __future__ import annotations

from copy import deepcopy

from purpleguard.models import Evidence, Finding, FindingStatus

# Map related CWEs into canonical families for cross-engine correlation.
_CWE_FAMILIES: dict[str, str] = {
    "CWE-798": "secrets",
    "CWE-259": "secrets",
    "CWE-321": "secrets",
    "CWE-522": "secrets",
    "CWE-89": "sqli",
    "CWE-78": "cmdi",
    "CWE-79": "xss",
    "CWE-22": "path-traversal",
    "CWE-94": "code-injection",
    "CWE-502": "deserialization",
    "CWE-918": "ssrf",
    "CWE-611": "xxe",
    "CWE-295": "tls-validation",
    "CWE-639": "authz",
    "CWE-862": "authz",
    "CWE-863": "authz",
    "CWE-352": "csrf",
    "CWE-601": "open-redirect",
    "CWE-400": "dos",
    "CWE-770": "dos",
    "CWE-1333": "dos",
    "CWE-200": "info-disclosure",
    "CWE-209": "info-disclosure",
    "CWE-359": "pii-exposure",
    "CWE-327": "weak-crypto",
    "CWE-328": "weak-crypto",
    "CWE-330": "weak-crypto",
    "CWE-319": "cleartext-transport",
    "CWE-614": "insecure-cookie",
    "CWE-693": "missing-hardening",
    "CWE-942": "cors",
}


def _cwe_families(cwes: list[str]) -> set[str]:
    return {_CWE_FAMILIES.get(c, c) for c in cwes}


def _normalise_endpoint(ep: str) -> str:
    """Normalise an endpoint string for cross-engine matching (strip method/query, collapse IDs)."""
    path = ep.strip().split()[-1].split("?", 1)[0].rstrip("/") or "/"
    parts: list[str] = []
    for seg in path.strip("/").split("/"):
        if not seg:
            continue
        if (
            seg.isdigit()
            or seg.startswith(":")
            or (seg.startswith("<") and seg.endswith(">"))
            or (seg.startswith("{") and seg.endswith("}"))
        ):
            parts.append("{id}")
        else:
            parts.append(seg)
    return "/" + "/".join(parts)


def _lines_overlap(a: Finding, b: Finding, tolerance: int = 1) -> bool:
    if a.location.start_line is None or b.location.start_line is None:
        return False
    a_start = a.location.start_line
    a_end = a.location.end_line or a_start
    b_start = b.location.start_line
    b_end = b.location.end_line or b_start
    return not (a_end + tolerance < b_start or b_end + tolerance < a_start)


def _can_correlate(a: Finding, b: Finding) -> bool:
    """Determine if two findings from different engines describe the same underlying flaw."""
    if set(a.engines) == set(b.engines):
        return False

    fam_a = _cwe_families(a.cwe)
    fam_b = _cwe_families(b.cwe)
    if not (fam_a & fam_b):
        return False

    # Same file + overlapping lines (e.g., SAST+Secrets, IaC+Secrets, SAST+IAST)
    if a.location.path and b.location.path and a.location.path == b.location.path:
        if _lines_overlap(a, b):
            return True
        if a.location.symbol and b.location.symbol and a.location.symbol == b.location.symbol:
            return True
        if a.location.resource and b.location.resource and a.location.resource == b.location.resource:
            return True
        if (a.location.kind == "endpoint") != (b.location.kind == "endpoint"):
            src, ep = (a, b) if b.location.kind == "endpoint" else (b, a)
            if src.location.symbol and ep.location.endpoint:
                ep_parts = _normalise_endpoint(ep.location.endpoint).strip("/").split("/")
                if src.location.symbol in ep_parts:
                    return True

    # Endpoint + parameter match (e.g., SAST+DAST)
    if (
        a.location.endpoint
        and b.location.endpoint
        and _normalise_endpoint(a.location.endpoint) == _normalise_endpoint(b.location.endpoint)
        and (
            not a.location.parameter
            or not b.location.parameter
            or a.location.parameter == b.location.parameter
        )
    ):
        return True

    return False


def _merge_findings(primary: Finding, secondary: Finding) -> Finding:
    """Merge two corroborating findings into one confirmed finding."""
    merged = deepcopy(primary)

    # Preserve primary anchor fingerprint, upgrade status to confirmed
    merged.status = FindingStatus.CONFIRMED

    # Combine engines preserving order and uniqueness
    for eng in secondary.engines:
        if eng not in merged.engines:
            merged.engines.append(eng)

    # Combine CWEs preserving order and uniqueness
    for cwe in secondary.cwe:
        if cwe not in merged.cwe:
            merged.cwe.append(cwe)

    # Keep highest severity
    if secondary.severity.rank > merged.severity.rank:
        merged.severity = secondary.severity

    # Boost confidence via noisy-OR: 1 - (1 - c1)*(1 - c2)
    boosted = 1.0 - (1.0 - merged.confidence) * (1.0 - secondary.confidence)
    merged.confidence = min(1.0, round(boosted, 4))

    # Preserve all evidence without duplicating identical entries
    existing_keys = {(e.engine, e.summary, e.snippet) for e in merged.evidence}
    for ev in secondary.evidence:
        key = (ev.engine, ev.summary, ev.snippet)
        if key not in existing_keys:
            merged.evidence.append(
                Evidence(engine=ev.engine, summary=ev.summary, snippet=ev.snippet, trace=ev.trace)
            )
            existing_keys.add(key)

    # Preserve rotate_first if either requires it
    if secondary.remediation.rotate_first and not merged.remediation.rotate_first:
        merged.remediation = secondary.remediation

    return merged


def rank_findings(findings: list[Finding]) -> list[Finding]:
    """Deterministically rank findings by risk_score = severity_weight * confidence."""
    return sorted(
        findings,
        key=lambda f: (
            -f.risk_score,
            -f.severity.rank,
            f.location.path or "",
            f.location.start_line or 0,
            f.rule_id,
            f.fingerprint,
        ),
    )


def correlate_findings(findings: list[Finding]) -> list[Finding]:
    """Deduplicate identical fingerprints and correlate corroborating cross-engine findings.

    Enforces asymmetric correlation (REQ-GRD-006): absence of dynamic findings
    never deletes or downgrades static findings.
    """
    # Step 1: Deduplicate exact same fingerprint from same engine
    deduped: list[Finding] = []
    seen_fp_engine: set[tuple[str, tuple[str, ...]]] = set()
    for finding in findings:
        key = (finding.fingerprint, tuple(sorted(finding.engines)))
        if key in seen_fp_engine:
            continue
        seen_fp_engine.add(key)
        deduped.append(finding)

    # Step 2: Cross-engine correlation
    merged_list: list[Finding] = []
    for candidate in deduped:
        matched_idx: int | None = None
        for idx, existing in enumerate(merged_list):
            if _can_correlate(existing, candidate):
                matched_idx = idx
                break
        if matched_idx is not None:
            merged_list[matched_idx] = _merge_findings(merged_list[matched_idx], candidate)
        else:
            merged_list.append(candidate)

    return rank_findings(merged_list)
