"""Engine registry and scan orchestrator."""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path

from purpleguard.correlation import correlate_findings
from purpleguard.discovery import discover_files
from purpleguard.engines.iac import IaCEngine
from purpleguard.engines.sast import SASTEngine
from purpleguard.engines.secrets import SecretsEngine
from purpleguard.engines.stubs import DASTEngine, IASTEngine, PentestEngine, SCAEngine
from purpleguard.guardrails import GuardrailViolation
from purpleguard.models import EngineResult, Finding, ScanContext, SecurityEngine

ALL_ENGINES: tuple[type[SecurityEngine], ...] = (
    SASTEngine,
    SecretsEngine,
    IaCEngine,
    SCAEngine,
    DASTEngine,
    IASTEngine,
    PentestEngine,
)

DEFAULT_STATIC_ENGINES: tuple[str, ...] = ("sast", "secrets", "iac", "sca")


def get_all_engines() -> list[SecurityEngine]:
    return [cls() for cls in ALL_ENGINES]


def get_engine_map() -> dict[str, SecurityEngine]:
    return {eng.engine_id: eng for eng in get_all_engines()}


@dataclass
class ScanReport:
    target: str
    engines_executed: list[str]
    engine_results: list[EngineResult]
    findings: list[Finding]
    errors: list[str] = field(default_factory=list)


def run_scan(
    target: Path,
    selected_engines: list[str] | None = None,
    exclude_engines: list[str] | None = None,
    dast_target_url: str | None = None,
    dast_allow_remote: bool = False,
    iast_enabled: bool = False,
    pentest_scope_path: Path | None = None,
    pentest_key_hex: str | None = None,
    env: dict[str, str] | None = None,
) -> ScanReport:
    """Orchestrate selected engines, normalize, correlate, and rank findings."""
    engine_map = get_engine_map()
    if selected_engines is None:
        chosen = list(DEFAULT_STATIC_ENGINES)
    else:
        unknown = [e for e in selected_engines if e not in engine_map]
        if unknown:
            raise GuardrailViolation(f"Unknown engine(s): {', '.join(unknown)}")
        chosen = list(selected_engines)

    if exclude_engines:
        excluded = set(exclude_engines)
        chosen = [e for e in chosen if e not in excluded]

    files = discover_files(target)
    context = ScanContext(
        target=target,
        files=files,
        dast_target_url=dast_target_url,
        dast_allow_remote=dast_allow_remote,
        iast_enabled=iast_enabled,
        pentest_scope_path=pentest_scope_path,
        pentest_public_key_hex=pentest_key_hex or (env or os.environ).get("PURPLEGUARD_SCOPE_KEY"),
        env=dict(env) if env is not None else dict(os.environ),
    )

    engine_results: list[EngineResult] = []
    raw_findings: list[Finding] = []
    errors: list[str] = []

    for engine_id in chosen:
        engine = engine_map[engine_id]
        try:
            res = engine.run(context)
        except GuardrailViolation:
            raise
        except Exception as exc:  # noqa: BLE001
            errors.append(f"Engine '{engine_id}' failed: {exc}")
            engine_results.append(
                EngineResult(
                    engine_id=engine_id,
                    status=engine.status,
                    findings=[],
                    errors=[str(exc)],
                )
            )
            continue

        engine_results.append(res)
        raw_findings.extend(res.findings)
        errors.extend(res.errors)

    correlated = correlate_findings(raw_findings)
    return ScanReport(
        target=str(target),
        engines_executed=chosen,
        engine_results=engine_results,
        findings=correlated,
        errors=errors,
    )
