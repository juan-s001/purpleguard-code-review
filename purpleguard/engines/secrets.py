"""Secrets Engine — provider & high-entropy detection, custom rules, git history scanning, strict redaction."""

from __future__ import annotations

from dataclasses import dataclass
import math
from pathlib import Path
import re
import subprocess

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
        rule_id="secrets.aws-sts-key",
        title="Hardcoded AWS Temporary STS Access Key ID",
        severity=Severity.HIGH,
        confidence=0.94,
        pattern=re.compile(r"\b(ASIA[0-9A-Z]{16})\b"),
        group_index=1,
    ),
    _SecretRule(
        rule_id="secrets.github-fine-grained-pat",
        title="Hardcoded GitHub Fine-Grained Personal Access Token",
        severity=Severity.CRITICAL,
        confidence=0.96,
        pattern=re.compile(r"\b(github_pat_[A-Za-z0-9_]{22,})\b"),
        group_index=1,
    ),
    _SecretRule(
        rule_id="secrets.stripe-restricted-key",
        title="Hardcoded Stripe Live Restricted Key",
        severity=Severity.HIGH,
        confidence=0.95,
        pattern=re.compile(r"\b(rk_live_[0-9a-zA-Z]{24,})\b"),
        group_index=1,
    ),
    _SecretRule(
        rule_id="secrets.slack-webhook",
        title="Hardcoded Slack Incoming Webhook URL",
        severity=Severity.HIGH,
        confidence=0.95,
        pattern=re.compile(r"(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{16,})"),
        group_index=1,
    ),
    _SecretRule(
        rule_id="secrets.aws-secret-access-key",
        title="Hardcoded AWS Secret Access Key",
        severity=Severity.CRITICAL,
        confidence=0.95,
        pattern=re.compile(
            r"""(?i)\baws[_-]?(?:secret[_-]?access[_-]?key|secret[_-]?key|access[_-]?secret)\b\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?"""
        ),
        group_index=1,
        min_entropy=3.5,
    ),
    _SecretRule(
        rule_id="secrets.google-api-key",
        title="Hardcoded Google API Key",
        severity=Severity.HIGH,
        confidence=0.95,
        pattern=re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"),
        group_index=1,
    ),
    _SecretRule(
        rule_id="secrets.jwt-token",
        title="Hardcoded JSON Web Token (JWT)",
        severity=Severity.HIGH,
        confidence=0.92,
        pattern=re.compile(
            r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b"
        ),
        group_index=1,
        min_entropy=3.5,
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
        rule_id="secrets.openai-api-key",
        title="Hardcoded OpenAI API Key",
        severity=Severity.CRITICAL,
        confidence=0.95,
        pattern=re.compile(r"\b(sk-proj-[A-Za-z0-9_\-]{32,}|sk-[A-Za-z0-9]{48})\b"),
        group_index=1,
    ),
    _SecretRule(
        rule_id="secrets.anthropic-api-key",
        title="Hardcoded Anthropic API Key",
        severity=Severity.CRITICAL,
        confidence=0.96,
        pattern=re.compile(r"\b(sk-ant-api\d{2}-[A-Za-z0-9_\-]{32,})\b"),
        group_index=1,
    ),
    _SecretRule(
        rule_id="secrets.pypi-token",
        title="Hardcoded PyPI API Token",
        severity=Severity.CRITICAL,
        confidence=0.96,
        pattern=re.compile(r"\b(pypi-[A-Za-z0-9_\-]{50,})\b"),
        group_index=1,
    ),
    _SecretRule(
        rule_id="secrets.npm-token",
        title="Hardcoded npm Access Token",
        severity=Severity.CRITICAL,
        confidence=0.96,
        pattern=re.compile(r"\b(npm_[A-Za-z0-9]{36})\b"),
        group_index=1,
    ),
    _SecretRule(
        rule_id="secrets.sendgrid-api-key",
        title="Hardcoded SendGrid API Key",
        severity=Severity.HIGH,
        confidence=0.95,
        pattern=re.compile(r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b"),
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
        rule_id="secrets.db-connection-uri",
        title="Database Connection URI with Embedded Password",
        severity=Severity.HIGH,
        confidence=0.92,
        pattern=re.compile(
            r"""(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s/"']+:([^@\s/"']{8,})@"""
        ),
        group_index=1,
        min_entropy=2.5,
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
    description = "Secret & credential scanner (providers, custom rules, git history, strict redaction)"

    def _compile_rules(self, context: ScanContext, errors: list[str]) -> list[_SecretRule]:
        rules = list(_RULES)
        for custom in context.custom_secret_rules:
            try:
                pat = re.compile(custom.pattern)
            except re.error as exc:
                errors.append(f"Invalid regex in custom secret rule '{custom.rule_id}': {exc}")
                continue
            group_idx = 1 if pat.groups >= 1 else 0
            rules.insert(
                0,
                _SecretRule(
                    rule_id=custom.rule_id,
                    title=custom.title,
                    severity=custom.severity,
                    confidence=custom.confidence,
                    pattern=pat,
                    group_index=group_idx,
                    min_entropy=custom.min_entropy,
                ),
            )
        return rules

    def _scan_line(
        self,
        *,
        line: str,
        lineno: int,
        rel_path: str,
        rules: list[_SecretRule],
        commit_sha: str | None = None,
    ) -> list[Finding]:
        if "purpleguard:ignore-secret" in line:
            return []

        findings: list[Finding] = []
        matched_specific = False
        for rule in rules:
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
                fp_scope = f"{rel_path}@{commit_sha}" if commit_sha else rel_path
                fp = hash_secret_fingerprint(rule.rule_id, fp_scope, raw_secret)
                commit_note = f" in git commit {commit_sha}" if commit_sha else ""

                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        title=rule.title + (f" (git history {commit_sha})" if commit_sha else ""),
                        cwe=["CWE-798"],
                        engines=["secrets"],
                        severity=rule.severity,
                        confidence=rule.confidence,
                        location=Location(
                            kind="source",
                            path=rel_path,
                            start_line=lineno,
                            end_line=lineno,
                            resource=f"commit:{commit_sha}" if commit_sha else None,
                        ),
                        evidence=[
                            Evidence(
                                engine="secrets",
                                summary=f"Detected potential credential ({redacted}){commit_note}; raw value redacted.",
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
        return findings

    def _scan_git_history(
        self,
        root: Path,
        rules: list[_SecretRule],
        max_commits: int,
        errors: list[str],
    ) -> list[Finding]:
        repo_dir = root.parent if root.is_file() else root
        proc = subprocess.run(
            ["git", "-C", str(repo_dir), "log", "-p", "--no-color", "-n", str(max_commits)],
            capture_output=True,
            text=True,
            errors="ignore",
            check=False,
        )
        if proc.returncode != 0:
            errors.append(f"git history scan skipped: {proc.stderr.strip() or 'not a git repository'}")
            return []

        findings: list[Finding] = []
        current_commit: str | None = None
        current_file = "<git-history>"
        current_line = 0
        hunk_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)")

        for raw_line in proc.stdout.splitlines():
            if raw_line.startswith("commit "):
                current_commit = raw_line.split()[1][:10]
            elif raw_line.startswith("+++ b/"):
                current_file = raw_line[6:].strip()
            elif raw_line.startswith("@@ "):
                m = hunk_re.match(raw_line)
                current_line = int(m.group(1)) - 1 if m else 0
            elif raw_line.startswith("+") and not raw_line.startswith("+++"):
                current_line += 1
                added_content = raw_line[1:]
                findings.extend(
                    self._scan_line(
                        line=added_content,
                        lineno=max(1, current_line),
                        rel_path=current_file,
                        rules=rules,
                        commit_sha=current_commit,
                    )
                )
        return findings

    def run(self, context: ScanContext) -> EngineResult:
        findings: list[Finding] = []
        errors: list[str] = []
        root = context.target.resolve()
        rules = self._compile_rules(context, errors)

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
                findings.extend(
                    self._scan_line(line=line, lineno=lineno, rel_path=rel_path, rules=rules)
                )

        if context.scan_git_history:
            findings.extend(
                self._scan_git_history(root, rules, context.git_max_commits, errors)
            )

        return EngineResult(
            engine_id=self.engine_id,
            status=self.status,
            findings=findings,
            errors=errors,
        )
