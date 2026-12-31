"""Regression tests for correlation endpoint normalization and authz CWE families."""

from __future__ import annotations

import unittest

from purpleguard.correlation import _normalise_endpoint, correlate_findings
from purpleguard.models import Evidence, Finding, FindingStatus, Location, Remediation, Severity


def _f(
    rule_id: str,
    engine: str,
    cwe: str,
    endpoint: str,
    *,
    param: str | None = None,
    symbol: str | None = None,
    path: str | None = None,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        title=rule_id,
        cwe=[cwe],
        engines=[engine],
        severity=Severity.HIGH,
        confidence=0.85,
        location=Location(
            kind="endpoint",
            path=path,
            endpoint=endpoint,
            parameter=param,
            symbol=symbol,
        ),
        evidence=[Evidence(engine=engine, summary=f"{engine} evidence")],
        remediation=Remediation(summary="fix"),
        fingerprint=f"sha256:{engine}:{rule_id}:{endpoint}",
    )


class TestCorrelationHardening(unittest.TestCase):
    def test_normalise_endpoint_collapses_ids_and_methods(self) -> None:
        self.assertEqual(_normalise_endpoint("GET /api/records/42?q=x"), "/api/records/{id}")
        self.assertEqual(_normalise_endpoint("/api/records/{record_id}/"), "/api/records/{id}")
        self.assertEqual(_normalise_endpoint("POST /users/:id"), "/users/{id}")
        self.assertEqual(_normalise_endpoint("GET /items/<int:id>"), "/items/{id}")

    def test_sast_dast_endpoint_normalisation_and_authz_family(self) -> None:
        sast_f = _f("sast.cwe-862.missing-authz", "sast", "CWE-862", "/api/records/{id}", symbol="records")
        dast_f = _f("dast.cwe-639.bola", "dast", "CWE-639", "GET /api/records/42?q=x", param="q")
        out = correlate_findings([sast_f, dast_f])
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].status, FindingStatus.CONFIRMED)
        self.assertEqual(set(out[0].engines), {"sast", "dast"})


if __name__ == "__main__":
    unittest.main()
