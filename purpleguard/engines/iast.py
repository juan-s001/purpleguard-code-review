"""Phase 4: IAST Engine — test-only runtime instrumentation (never in production).

Design highlights:
- Enforces REQ-GRD-008: requires explicit test-mode opt-in AND aborts if any
  production environment indicator is present.
- Provides `IASTSession` (context manager using Python's stdlib `sys.addaudithook`)
  to observe runtime security sinks during automated test execution and map them
  back to source file, line number, and enclosing function (`symbol`).
- Persists runtime observations to JSON and normalizes them into canonical
  PurpleGuard Findings (`engines=["iast"]`), correlating with SAST findings on
  `(path, line/symbol, CWE_family)` into `CONFIRMED` findings.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
import traceback
from typing import Any, Mapping

from purpleguard.guardrails import validate_iast_environment
from purpleguard.models import (
    EngineResult,
    EngineStatus,
    Evidence,
    Finding,
    Location,
    Remediation,
    ScanContext,
    SecurityEngine,
    Severity,
    compute_fingerprint,
)

_IAST_FILE = Path(__file__).resolve()


@dataclass(frozen=True)
class IASTObservation:
    rule_id: str
    title: str
    cwe: str
    severity: str
    path: str
    line: int
    symbol: str
    summary: str
    remediation: str
    observed_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "cwe": self.cwe,
            "severity": self.severity,
            "path": self.path,
            "line": self.line,
            "symbol": self.symbol,
            "summary": self.summary,
            "remediation": self.remediation,
            "observed_at": self.observed_at,
        }


def _find_caller_frame(target_root: Path) -> tuple[str, int, str] | None:
    """Walk the current call stack to locate the first frame inside target_root."""
    resolved_root = target_root.resolve()
    frames = traceback.extract_stack()
    for frame in reversed(frames):
        if not frame.filename or frame.filename.startswith("<"):
            continue
        try:
            fpath = Path(frame.filename).resolve()
        except OSError:
            continue
        if fpath == _IAST_FILE:
            continue
        try:
            rel = fpath.relative_to(resolved_root).as_posix()
            return rel, int(frame.lineno or 1), str(frame.name or "<module>")
        except ValueError:
            continue
    return None


class IASTSession:
    """Test-only runtime IAST sensor backed by Python's stdlib `sys.addaudithook`.

    Usage inside tests:
        with IASTSession(target_root=Path("."), opt_in=True) as session:
            run_app_tests()
        session.save(Path(".purpleguard-iast.json"))
    """

    # Note: Python audit hooks cannot be removed once registered, so we gate the
    # singleton hook via an active session pointer that is cleared on __exit__.
    _active_session: "IASTSession | None" = None
    _hook_installed: bool = False

    def __init__(
        self,
        target_root: Path,
        *,
        env: Mapping[str, str] | None = None,
        opt_in: bool = False,
    ) -> None:
        self.target_root = target_root.resolve()
        self.env = dict(env) if env is not None else dict(os.environ)
        self.opt_in = opt_in
        self.observations: list[IASTObservation] = []
        self._seen: set[tuple[str, str, int]] = set()
        self._in_hook = False

    def _record(
        self,
        *,
        rule_id: str,
        title: str,
        cwe: str,
        severity: str,
        summary: str,
        remediation: str,
        caller: tuple[str, int, str] | None = None,
    ) -> None:
        loc = caller or _find_caller_frame(self.target_root)
        if loc is None:
            return
        rel_path, lineno, symbol = loc
        key = (rule_id, rel_path, lineno)
        if key in self._seen:
            return
        self._seen.add(key)
        self.observations.append(
            IASTObservation(
                rule_id=rule_id,
                title=title,
                cwe=cwe,
                severity=severity,
                path=rel_path,
                line=lineno,
                symbol=symbol,
                summary=summary,
                remediation=remediation,
                observed_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            )
        )

    def record_sql(self, query: str) -> None:
        """Explicit test-suite hook for observing dynamic SQL queries at runtime."""
        q_lower = query.lower()
        if any(kw in q_lower for kw in ("select ", "insert ", "update ", "delete ", "drop ")):
            # Flag unparameterized string-interpolated queries observed with literal quotes or tautologies
            if ("'" in query and "=" in query) or "--" in query or " or " in q_lower:
                self._record(
                    rule_id="iast.cwe-089.sql-injection",
                    title="Runtime SQL query built with inline string values",
                    cwe="CWE-89",
                    severity="high",
                    summary="Observed dynamic SQL string with inline literal values executed during test run.",
                    remediation="Use parameterized queries (bind variables) instead of string interpolation.",
                )

    @classmethod
    def _audit_dispatcher(cls, event: str, args: tuple[Any, ...]) -> None:
        session = cls._active_session
        if session is None or session._in_hook:
            return
        session._in_hook = True
        try:
            session._on_audit_event(event, args)
        finally:
            session._in_hook = False

    def _on_audit_event(self, event: str, args: tuple[Any, ...]) -> None:
        if event == "os.system":
            self._record(
                rule_id="iast.cwe-078.command-injection",
                title="Runtime shell command execution via os.system()",
                cwe="CWE-78",
                severity="critical",
                summary="Observed os.system() shell invocation at runtime during test execution.",
                remediation="Use subprocess.run() with an argument list and shell=False.",
            )
        elif event == "subprocess.Popen":
            # args: (executable, cmd_args, cwd, env)
            cmd_args = args[1] if len(args) > 1 else None
            if isinstance(cmd_args, (list, tuple)) and len(cmd_args) >= 2:
                first = str(cmd_args[0])
                if first.endswith(("/sh", "/bash", "sh", "bash", "cmd.exe")) and "-c" in [str(a) for a in cmd_args]:
                    self._record(
                        rule_id="iast.cwe-078.command-injection",
                        title="Runtime shell invocation via subprocess shell=True",
                        cwe="CWE-78",
                        severity="critical",
                        summary="Observed subprocess shell invocation ('sh -c') at runtime during test execution.",
                        remediation="Pass an explicit argument list to subprocess.run() with shell=False.",
                    )
        elif event == "pickle.find_class":
            self._record(
                rule_id="iast.cwe-502.insecure-deserialization",
                title="Runtime pickle deserialization observed",
                cwe="CWE-502",
                severity="critical",
                summary="Observed pickle.find_class() during runtime deserialization in test execution.",
                remediation="Replace pickle with JSON or another safe serialization format for untrusted data.",
            )
        elif event == "open":
            # args: (path, mode, flags)
            raw_path = str(args[0]) if args else ""
            if ".." in raw_path.replace("\\", "/").split("/"):
                self._record(
                    rule_id="iast.cwe-022.path-traversal",
                    title="Runtime file open() with path traversal segment ('..')",
                    cwe="CWE-22",
                    severity="high",
                    summary=f"Observed open() on path containing '..' traversal segment ({raw_path!r}).",
                    remediation="Sanitize filenames with os.path.basename() and enforce base-directory containment.",
                )
        elif event == "exec":
            # args: (code_object,)
            code_obj = args[0] if args else None
            if getattr(code_obj, "co_filename", "") == "<string>":
                self._record(
                    rule_id="iast.cwe-094.code-injection",
                    title="Runtime dynamic code execution (eval/exec)",
                    cwe="CWE-94",
                    severity="critical",
                    summary="Observed runtime execution of dynamically compiled '<string>' code object.",
                    remediation="Avoid eval/exec; use ast.literal_eval() or an explicit parser.",
                )

    def __enter__(self) -> "IASTSession":
        # Guardrail REQ-GRD-008: Enforce test-mode opt-in and block production!
        validate_iast_environment(self.env, opt_in_flag=self.opt_in)
        if not IASTSession._hook_installed:
            sys.addaudithook(IASTSession._audit_dispatcher)
            IASTSession._hook_installed = True
        IASTSession._active_session = self
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if IASTSession._active_session is self:
            IASTSession._active_session = None

    def save(self, output_path: Path) -> Path:
        payload = {
            "schema_version": "1.0",
            "mode": "test-only",
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "observations": [o.to_dict() for o in self.observations],
        }
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        return output_path


def load_iast_observations(obs_path: Path) -> list[Finding]:
    """Load persisted IAST runtime observations into canonical PurpleGuard Findings."""
    if not obs_path.is_file():
        return []
    raw = json.loads(obs_path.read_text(encoding="utf-8"))
    findings: list[Finding] = []
    for item in raw.get("observations", []):
        rule_id = str(item["rule_id"])
        rel_path = str(item["path"])
        lineno = int(item.get("line", 1))
        symbol = str(item.get("symbol", ""))
        fp = compute_fingerprint(rule_id, rel_path, f"{symbol}|{lineno}")
        findings.append(
            Finding(
                rule_id=rule_id,
                title=str(item["title"]),
                cwe=[str(item["cwe"])],
                engines=["iast"],
                severity=Severity.from_str(str(item.get("severity", "high"))),
                confidence=0.94,
                location=Location(
                    kind="runtime",
                    path=rel_path,
                    start_line=lineno,
                    end_line=lineno,
                    symbol=symbol or None,
                ),
                evidence=[
                    Evidence(
                        engine="iast",
                        summary=f"[Runtime test observation in {symbol or '<module>'}] {item['summary']}",
                    )
                ],
                remediation=Remediation(summary=str(item.get("remediation", "")), rotate_first=False),
                fingerprint=fp,
            )
        )
    return findings


class IASTEngine(SecurityEngine):
    engine_id = "iast"
    status = EngineStatus.READY
    description = "Runtime instrumentation during test suites, strictly blocked in production (sys.addaudithook)"

    def run(self, context: ScanContext) -> EngineResult:
        # Guardrail REQ-GRD-008: Always enforce test-mode opt-in and block production!
        validate_iast_environment(context.env, opt_in_flag=context.iast_enabled)

        obs_path = context.iast_observations_path
        if obs_path is None:
            root = context.target.parent if context.target.is_file() else context.target
            default_obs = root / ".purpleguard-iast.json"
            if default_obs.is_file():
                obs_path = default_obs

        if obs_path is None or not obs_path.is_file():
            return EngineResult(
                engine_id=self.engine_id,
                status=self.status,
                findings=[],
                notes=[
                    "IAST ready (test-mode verified); no runtime observations file found "
                    "(pass --iast-observations or run tests inside IASTSession)."
                ],
            )

        findings = load_iast_observations(obs_path)
        return EngineResult(
            engine_id=self.engine_id,
            status=self.status,
            findings=findings,
            notes=[f"Loaded {len(findings)} runtime IAST observation(s) from {obs_path.name}."],
        )
