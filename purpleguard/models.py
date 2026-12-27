"""Canonical unified finding model, scoring, and engine interfaces."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import hashlib
from pathlib import Path
from typing import Any


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def weight(self) -> float:
        return {
            Severity.CRITICAL: 10.0,
            Severity.HIGH: 8.0,
            Severity.MEDIUM: 5.0,
            Severity.LOW: 2.0,
            Severity.INFO: 0.5,
        }[self]

    @property
    def rank(self) -> int:
        return {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFO: 1,
        }[self]

    @classmethod
    def from_str(cls, value: str) -> "Severity":
        return cls(value.strip().lower())


class FindingStatus(str, Enum):
    OPEN = "open"
    CONFIRMED = "confirmed"


class EngineStatus(str, Enum):
    READY = "ready"
    STUB = "stub"


@dataclass(frozen=True)
class Location:
    kind: str  # "source", "iac", "dependency", "endpoint", "runtime"
    path: str | None = None
    start_line: int | None = None
    end_line: int | None = None
    symbol: str | None = None
    resource: str | None = None
    endpoint: str | None = None
    parameter: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "path": self.path,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "symbol": self.symbol,
            "resource": self.resource,
            "endpoint": self.endpoint,
            "parameter": self.parameter,
        }


@dataclass(frozen=True)
class FlowStep:
    """Shared representation of one source -> propagation -> sink step for SARIF codeFlows."""

    path: str
    line: int
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "line": self.line,
            "message": self.message,
        }


def build_trace(steps: list[FlowStep] | tuple[FlowStep, ...]) -> tuple[dict[str, Any], ...]:
    """Normalize a sequence of FlowStep objects into the canonical Evidence.trace tuple."""
    return tuple(step.to_dict() for step in steps)


@dataclass(frozen=True)
class Evidence:
    engine: str
    summary: str
    snippet: str | None = None
    trace: tuple[dict[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "engine": self.engine,
            "summary": self.summary,
        }
        if self.snippet is not None:
            data["snippet"] = self.snippet
        if self.trace:
            data["trace"] = [dict(step) for step in self.trace]
        return data


@dataclass(frozen=True)
class Remediation:
    summary: str
    rotate_first: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": self.summary,
            "rotate_first": self.rotate_first,
        }


def compute_fingerprint(
    rule_id: str,
    path: str | None,
    anchor: str,
) -> str:
    """Compute a deterministic, stable SHA-256 fingerprint for a finding."""
    normalized_path = (path or "").replace("\\", "/")
    payload = f"{rule_id}|{normalized_path}|{anchor.strip()}".encode("utf-8")
    return "sha256:" + hashlib.sha256(payload).hexdigest()[:32]


def compute_finding_id(fingerprint: str) -> str:
    """Deterministic short ID derived from the finding fingerprint."""
    digest = fingerprint.split(":", 1)[-1]
    return f"pg_{digest[:12]}"


@dataclass
class Finding:
    rule_id: str
    title: str
    cwe: list[str]
    engines: list[str]
    severity: Severity
    confidence: float
    location: Location
    evidence: list[Evidence]
    remediation: Remediation
    fingerprint: str
    status: FindingStatus = FindingStatus.OPEN
    id: str = ""
    first_seen: str = field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    baseline_state: str = "new"  # "new" | "baselined"

    def __post_init__(self) -> None:
        self.confidence = max(0.0, min(1.0, round(float(self.confidence), 4)))
        if not self.id:
            self.id = compute_finding_id(self.fingerprint)

    @property
    def risk_score(self) -> float:
        return round(self.severity.weight * self.confidence, 4)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "fingerprint": self.fingerprint,
            "title": self.title,
            "rule_id": self.rule_id,
            "cwe": list(self.cwe),
            "engines": list(self.engines),
            "status": self.status.value,
            "severity": self.severity.value,
            "confidence": self.confidence,
            "risk_score": self.risk_score,
            "location": self.location.to_dict(),
            "evidence": [e.to_dict() for e in self.evidence],
            "remediation": self.remediation.to_dict(),
            "baseline_state": self.baseline_state,
            "first_seen": self.first_seen,
        }


@dataclass
class ScanContext:
    target: Path
    files: list[Path]
    dast_target_url: str | None = None
    dast_allow_remote: bool = False
    dast_max_requests: int = 40
    iast_enabled: bool = False
    iast_observations_path: Path | None = None
    pentest_scope_path: Path | None = None
    pentest_public_key_hex: str | None = None
    pentest_ledger_path: Path | None = None
    sca_advisory_db: Path | None = None
    taint_enabled: bool = True
    taint_max_call_depth: int = 4
    taint_max_nodes: int = 5000
    extra_sql_sinks: set[str] = field(default_factory=set)
    extra_path_sanitizers: set[str] = field(default_factory=set)
    custom_sast_rules: list[Any] = field(default_factory=list)
    custom_secret_rules: list[Any] = field(default_factory=list)
    scan_git_history: bool = False
    git_max_commits: int = 100
    env: dict[str, str] = field(default_factory=dict)


@dataclass
class EngineResult:
    engine_id: str
    status: EngineStatus
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


class SecurityEngine:
    """Base interface implemented by all seven PurpleGuard engines."""

    engine_id: str = ""
    status: EngineStatus = EngineStatus.STUB
    description: str = ""

    def run(self, context: ScanContext) -> EngineResult:
        raise NotImplementedError
