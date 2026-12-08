"""Secrets Engine — high-signal secret detection with strict redaction and rotate-first guidance."""

from __future__ import annotations

from dataclasses import dataclass
import math
import re

from purpleguard.guardrails import hash_secret_fingerprint, redact_secret, scrub_text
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
)

_PLACEHOLDER_MARKERS = (
    "example",
    "changeme",
    "replace_me",
    "your_",
    "dummy",
    "placeholder",
    "sample",
    "fake",
    "not_a_secret",
    "xxxxxxxx",
    "00000000",
    "12345678",
)


@dataclass(frozen=True)
class _SecretRule:
    rule_id: str
    title: str
    severity: Severity
    confidence: float
    pattern: re.Pattern[str]
    group_index: int = 0
    min_entropy: float = 0.0


_RULES: tuple[_SecretRule, ...] = (
    _SecretRule(
        rule_id="secrets.aws-access-key",
        title="Hardcoded AWS Access Key ID",
        severity=Severity.CRITICAL,
        confidence=0.95,
        pattern=re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
        group_index=1,
    ),
    _SecretRule(
        rule_id="secrets.github-pat",
        title="Hardcoded GitHub Personal Access Token",
        severity=Severity.CRITICAL,
        confidence=0.96,
        pattern=re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{36,})\b"),
        group_index=1,
    ),
    _SecretRule(
        rule_id="secrets.stripe-live-key",
        title="Hardcoded Stripe Live Secret Key",
        severity=Severity.CRITICAL,
        confidence=0.96,
        pattern=re.compile(r"\b(sk_live_[0-9a-zA-Z]{24,})\b"),
        group_index=1,
    ),
    _SecretRule(
        rule_id="secrets.slack-token",
        title="Hardcoded Slack API Token",
        severity=Severity.HIGH,
        confidence=0.94,
        pattern=re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b"),
        group_index=1,
    ),
    _SecretRule(
        rule_id="secrets.private-key",
        title="Embedded Private Key Material",
        severity=Severity.CRITICAL,
        confidence=0.98,
        pattern=re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----)"),
        group_index=1,
    ),
    _SecretRule(
        rule_id="secrets.generic-assignment",
        title="Hardcoded High-Entropy Secret Assignment",
        severity=Severity.HIGH,
        confidence=0.84,
        pattern=re.compile(
            r"""(?i)\b(?:api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|db[_-]?password|password)\b\s*[:=]\s*(?:["']([^\s"']{16,})["']|([A-Za-z0-9/+_\-.=]{16,}))"""
        ),
        group_index=1,
        min_entropy=3.2,
    ),
)


def shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy (bits per character) of a string."""
    if not data:
        return 0.0
    freq: dict[str, int] = {}
    for ch in data:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def _is_placeholder(value: str) -> bool:
    lower = value.lower()
    if lower.startswith(("${", "{{", "<", "%(")):
        return True
    if any(marker in lower for marker in _PLACEHOLDER_MARKERS):
        return True
    if len(set(lower)) <= 3:
        return True
    return False


class SecretsEngine(SecurityEngine):
    engine_id = "secrets"
    status = EngineStatus.READY
    description = "Secret & credential scanner with strict redaction and rotate-first remediation"

    def run(self, context: ScanContext) -> EngineResult:
        findings: list[Finding] = []
        errors: list[str] = []
        root = context.target.resolve()

        for file_path in context.files:
            rel_path = (
                file_path.name
                if root.is_file()
                else file_path.resolve().relative_to(root).as_posix()
            )
            try:
                content = file_path.read_text(encoding="utf-8", errors="ignore")
            except OSError as exc:
                errors.append(f"IO error reading {rel_path}: {exc}")
                continue

            for lineno, line in enumerate(content.splitlines(), start=1):
                if "purpleguard:ignore-secret" in line:
                    continue

                matched_specific = False
                for rule in _RULES:
                    # Avoid double-reporting generic assignment on the same line as a specific provider rule
                    if rule.rule_id == "secrets.generic-assignment" and matched_specific:
                        continue

                    for match in rule.pattern.finditer(line):
                        raw_secret = match.group(rule.group_index)
                        if raw_secret is None and match.lastindex and match.lastindex >= 2:
                            raw_secret = match.group(2)
                        if not raw_secret or _is_placeholder(raw_secret):
                            continue
                        if rule.min_entropy > 0.0 and shannon_entropy(raw_secret) < rule.min_entropy:
                            continue

                        if rule.rule_id != "secrets.generic-assignment":
                            matched_specific = True

                        redacted = redact_secret(raw_secret)
                        redacted_snippet = scrub_text(line.strip(), [raw_secret])
                        fp = hash_secret_fingerprint(rule.rule_id, rel_path, raw_secret)

                        findings.append(
                            Finding(
                                rule_id=rule.rule_id,
                                title=rule.title,
                                cwe=["CWE-798"],
                                engines=["secrets"],
                                severity=rule.severity,
                                confidence=rule.confidence,
                                location=Location(
                                    kind="source",
                                    path=rel_path,
                                    start_line=lineno,
                                    end_line=lineno,
                                ),
                                evidence=[
                                    Evidence(
                                        engine="secrets",
                                        summary=f"Detected potential credential ({redacted}); raw value redacted.",
                                        snippet=redacted_snippet,
                                    )
                                ],
                                remediation=Remediation(
                                    summary=(
                                        "Rotate and revoke this credential immediately before removing it "
                                        "from code/history, then load it from a secrets manager or environment variable."
                                    ),
                                    rotate_first=True,
                                ),
                                fingerprint=fp,
                            )
                        )

        return EngineResult(
            engine_id=self.engine_id,
            status=self.status,
            findings=findings,
            errors=errors,
        )
