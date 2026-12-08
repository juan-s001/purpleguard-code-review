"""Honest stub for Phase 4 runtime engine (IAST): never fakes findings, always enforces guardrails."""

from __future__ import annotations

from purpleguard.guardrails import validate_iast_environment
from purpleguard.models import EngineResult, EngineStatus, ScanContext, SecurityEngine


class IASTEngine(SecurityEngine):
    engine_id = "iast"
    status = EngineStatus.STUB
    description = "Runtime instrumentation during test suites, never in production (Phase 4 stub)"

    def run(self, context: ScanContext) -> EngineResult:
        if context.iast_enabled:
            validate_iast_environment(context.env, opt_in_flag=True)
        return EngineResult(
            engine_id=self.engine_id,
            status=self.status,
            findings=[],
            notes=["IAST engine is a Phase 4 stub; no findings emitted."],
        )
