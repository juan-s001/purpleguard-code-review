"""Honest stubs for planned engines (Phase 2-4): never fake findings, always enforce guardrails."""

from __future__ import annotations

from purpleguard.guardrails import (
    validate_dast_target,
    validate_iast_environment,
    validate_pentest_scope,
)
from purpleguard.models import EngineResult, EngineStatus, ScanContext, SecurityEngine


class SCAEngine(SecurityEngine):
    engine_id = "sca"
    status = EngineStatus.STUB
    description = "Software Composition Analysis & SBOM generation (Phase 2 stub)"

    def run(self, context: ScanContext) -> EngineResult:
        return EngineResult(
            engine_id=self.engine_id,
            status=self.status,
            findings=[],
            notes=["SCA engine is a Phase 2 stub; no findings emitted."],
        )


class DASTEngine(SecurityEngine):
    engine_id = "dast"
    status = EngineStatus.STUB
    description = "Safe, non-destructive runtime probes, localhost-only by default (Phase 3 stub)"

    def run(self, context: ScanContext) -> EngineResult:
        if context.dast_target_url:
            validate_dast_target(
                context.dast_target_url,
                allow_remote=context.dast_allow_remote,
            )
        return EngineResult(
            engine_id=self.engine_id,
            status=self.status,
            findings=[],
            notes=["DAST engine is a Phase 3 stub; no findings emitted (SAST findings preserved)."],
        )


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


class PentestEngine(SecurityEngine):
    engine_id = "pentest"
    status = EngineStatus.STUB
    description = "Assisted human-in-the-loop pentest with signed scope requirement (Phase 3 stub)"

    def run(self, context: ScanContext) -> EngineResult:
        validate_pentest_scope(
            context.pentest_scope_path,
            key_hex=context.pentest_public_key_hex,
        )
        return EngineResult(
            engine_id=self.engine_id,
            status=self.status,
            findings=[],
            notes=["Pentest scope verified; engine is a Phase 3 stub and emitted no findings."],
        )
