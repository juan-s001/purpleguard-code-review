"""IaC Engine — static misconfiguration scanning for Terraform, Dockerfile, Kubernetes, and CloudFormation."""

from __future__ import annotations

from pathlib import Path
import re

from purpleguard.guardrails import redact_secret, scrub_text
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

_TF_RESOURCE_RE = re.compile(r'^\s*resource\s+"([^"]+)"\s+"([^"]+)"')
_DOCKER_SECRET_RE = re.compile(
    r"""^\s*(?:ENV|ARG)\s+([A-Z0-9_]*(?:PASSWORD|SECRET|API_KEY|TOKEN|PRIVATE_KEY)[A-Z0-9_]*)(?:\s*=\s*|\s+)(.+?)\s*$""",
    re.IGNORECASE,
)


def _is_dockerfile(path: Path) -> bool:
    name = path.name.lower()
    return name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile")


class IaCEngine(SecurityEngine):
    engine_id = "iac"
    status = EngineStatus.READY
    description = "Infrastructure-as-Code scanner (Terraform, Dockerfile, Kubernetes, CloudFormation)"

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
            suffix = file_path.suffix.lower()

            if suffix == ".tf":
                findings.extend(self._scan_terraform(file_path, rel_path, errors))
            elif _is_dockerfile(file_path):
                findings.extend(self._scan_dockerfile(file_path, rel_path, errors))
            elif suffix in (".yaml", ".yml"):
                findings.extend(self._scan_yaml(file_path, rel_path, errors))

        return EngineResult(
            engine_id=self.engine_id,
            status=self.status,
            findings=findings,
            errors=errors,
        )

    def _make_finding(
        self,
        *,
        rule_id: str,
        title: str,
        cwe: str,
        severity: Severity,
        confidence: float,
        rel_path: str,
        lineno: int,
        resource: str | None,
        summary: str,
        snippet: str,
        remediation: str,
        rotate_first: bool = False,
    ) -> Finding:
        anchor = f"{resource or 'line'}|{snippet}"
        fp = compute_fingerprint(rule_id, rel_path, anchor)
        return Finding(
            rule_id=rule_id,
            title=title,
            cwe=[cwe],
            engines=["iac"],
            severity=severity,
            confidence=confidence,
            location=Location(
                kind="iac",
                path=rel_path,
                start_line=lineno,
                end_line=lineno,
                resource=resource,
            ),
            evidence=[Evidence(engine="iac", summary=summary, snippet=snippet)],
            remediation=Remediation(summary=remediation, rotate_first=rotate_first),
            fingerprint=fp,
        )

    def _scan_terraform(self, path: Path, rel_path: str, errors: list[str]) -> list[Finding]:
        findings: list[Finding] = []
        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError as exc:
            errors.append(f"IO error reading {rel_path}: {exc}")
            return findings

        current_resource: str | None = None
        for lineno, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//")):
                continue

            res_match = _TF_RESOURCE_RE.match(line)
            if res_match:
                current_resource = f"{res_match.group(1)}.{res_match.group(2)}"

            if re.search(r'\bacl\s*=\s*"public-read(?:-write)?"', stripped):
                findings.append(
                    self._make_finding(
                        rule_id="iac.terraform.public-s3-acl",
                        title="Public S3 bucket ACL configured",
                        cwe="CWE-732",
                        severity=Severity.HIGH,
                        confidence=0.95,
                        rel_path=rel_path,
                        lineno=lineno,
                        resource=current_resource,
                        summary="S3 bucket ACL grants public read/write access.",
                        snippet=stripped,
                        remediation="Set acl = \"private\" and enable aws_s3_bucket_public_access_block.",
                    )
                )

            if re.search(r'cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0/0"\s*\]', stripped):
                findings.append(
                    self._make_finding(
                        rule_id="iac.terraform.open-cidr-ingress",
                        title="Security group allows unrestricted 0.0.0.0/0 ingress",
                        cwe="CWE-284",
                        severity=Severity.HIGH,
                        confidence=0.90,
                        rel_path=rel_path,
                        lineno=lineno,
                        resource=current_resource,
                        summary="Ingress rule exposes network ports to the entire internet (0.0.0.0/0).",
                        snippet=stripped,
                        remediation="Restrict cidr_blocks to specific trusted IP ranges or internal VPC CIDRs.",
                    )
                )

            if re.search(r'\b(?:storage_)?encrypted\s*=\s*false\b', stripped):
                findings.append(
                    self._make_finding(
                        rule_id="iac.terraform.unencrypted-storage",
                        title="Storage resource encryption explicitly disabled",
                        cwe="CWE-311",
                        severity=Severity.MEDIUM,
                        confidence=0.92,
                        rel_path=rel_path,
                        lineno=lineno,
                        resource=current_resource,
                        summary="Encryption at rest is explicitly disabled.",
                        snippet=stripped,
                        remediation="Enable encryption at rest (encrypted = true / storage_encrypted = true).",
                    )
                )

            if re.search(r'"Action"\s*:\s*"\*"|actions\s*=\s*\[\s*"\*"\s*\]', stripped):
                findings.append(
                    self._make_finding(
                        rule_id="iac.terraform.wildcard-iam",
                        title="Overly permissive wildcard IAM Action ('*')",
                        cwe="CWE-269",
                        severity=Severity.HIGH,
                        confidence=0.88,
                        rel_path=rel_path,
                        lineno=lineno,
                        resource=current_resource,
                        summary="IAM policy grants unrestricted wildcard actions.",
                        snippet=stripped,
                        remediation="Apply least privilege by listing only required IAM actions.",
                    )
                )

        return findings

    def _scan_dockerfile(self, path: Path, rel_path: str, errors: list[str]) -> list[Finding]:
        findings: list[Finding] = []
        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError as exc:
            errors.append(f"IO error reading {rel_path}: {exc}")
            return findings

        has_from = False
        has_non_root_user = False
        first_from_line = 1

        for lineno, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            if stripped.upper().startswith("FROM "):
                if not has_from:
                    first_from_line = lineno
                has_from = True

            user_match = re.match(r"^\s*USER\s+(\S+)", stripped, re.IGNORECASE)
            if user_match:
                user_val = user_match.group(1).strip().lower()
                if user_val in ("root", "0", "0:0"):
                    findings.append(
                        self._make_finding(
                            rule_id="iac.dockerfile.root-user",
                            title="Container explicitly runs as root user",
                            cwe="CWE-250",
                            severity=Severity.MEDIUM,
                            confidence=0.92,
                            rel_path=rel_path,
                            lineno=lineno,
                            resource="dockerfile.user",
                            summary="Explicit USER root increases blast radius on container breakout.",
                            snippet=stripped,
                            remediation="Create and switch to a dedicated non-root USER.",
                        )
                    )
                else:
                    has_non_root_user = True

            if re.search(r"(?i)\b(?:curl|wget)\b.+\|\s*(?:ba)?sh\b", stripped):
                findings.append(
                    self._make_finding(
                        rule_id="iac.dockerfile.curl-pipe-shell",
                        title="Unverified remote script piped directly to shell",
                        cwe="CWE-829",
                        severity=Severity.HIGH,
                        confidence=0.90,
                        rel_path=rel_path,
                        lineno=lineno,
                        resource="dockerfile.run",
                        summary="Piping remote scripts directly into sh/bash skips integrity verification.",
                        snippet=stripped,
                        remediation="Download artifacts, verify SHA-256 checksums/signatures, then execute.",
                    )
                )

            secret_match = _DOCKER_SECRET_RE.match(stripped)
            if secret_match:
                var_name = secret_match.group(1)
                raw_val = secret_match.group(2).strip().strip("'\"")
                if raw_val and not raw_val.startswith(("$", "{", "<")):
                    redacted_snippet = scrub_text(stripped, [raw_val])
                    findings.append(
                        self._make_finding(
                            rule_id="iac.dockerfile.hardcoded-secret-env",
                            title=f"Hardcoded secret in Dockerfile ENV/ARG ({var_name})",
                            cwe="CWE-798",
                            severity=Severity.HIGH,
                            confidence=0.90,
                            rel_path=rel_path,
                            lineno=lineno,
                            resource=f"dockerfile.env.{var_name}",
                            summary=(
                                f"Sensitive variable '{var_name}' hardcoded in image layer "
                                f"({redact_secret(raw_val)})."
                            ),
                            snippet=redacted_snippet,
                            remediation=(
                                "Rotate the secret immediately and inject it at runtime via a secrets manager "
                                "or BuildKit --mount=type=secret."
                            ),
                            rotate_first=True,
                        )
                    )

        if has_from and not has_non_root_user and not any(
            f.rule_id == "iac.dockerfile.root-user" for f in findings
        ):
            findings.append(
                self._make_finding(
                    rule_id="iac.dockerfile.root-user",
                    title="Dockerfile missing non-root USER instruction",
                    cwe="CWE-250",
                    severity=Severity.MEDIUM,
                    confidence=0.85,
                    rel_path=rel_path,
                    lineno=first_from_line,
                    resource="dockerfile.user",
                    summary="No non-root USER instruction found; container defaults to running as root.",
                    snippet=lines[first_from_line - 1].strip(),
                    remediation="Add a non-root USER instruction before ENTRYPOINT/CMD.",
                )
            )

        return findings

    def _scan_yaml(self, path: Path, rel_path: str, errors: list[str]) -> list[Finding]:
        findings: list[Finding] = []
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError as exc:
            errors.append(f"IO error reading {rel_path}: {exc}")
            return findings

        is_k8s = "apiVersion:" in text and "kind:" in text
        is_cfn = "AWSTemplateFormatVersion" in text or "AWS::" in text
        if not (is_k8s or is_cfn):
            return findings

        lines = text.splitlines()
        resource_kind: str | None = None
        for lineno, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            if stripped.startswith("kind:"):
                resource_kind = stripped.split(":", 1)[1].strip()

            if is_k8s and re.match(r"^privileged\s*:\s*true\b", stripped, re.IGNORECASE):
                findings.append(
                    self._make_finding(
                        rule_id="iac.k8s.privileged-container",
                        title="Kubernetes container runs in privileged mode",
                        cwe="CWE-250",
                        severity=Severity.CRITICAL,
                        confidence=0.96,
                        rel_path=rel_path,
                        lineno=lineno,
                        resource=resource_kind or "k8s.workload",
                        summary="securityContext.privileged: true grants full host capabilities.",
                        snippet=stripped,
                        remediation="Set privileged: false and drop unnecessary Linux capabilities.",
                    )
                )

            if is_k8s and re.match(r"^(?:runAsUser\s*:\s*0|runAsNonRoot\s*:\s*false)\b", stripped):
                findings.append(
                    self._make_finding(
                        rule_id="iac.k8s.run-as-root",
                        title="Kubernetes container configured to run as root",
                        cwe="CWE-250",
                        severity=Severity.HIGH,
                        confidence=0.92,
                        rel_path=rel_path,
                        lineno=lineno,
                        resource=resource_kind or "k8s.workload",
                        summary="Container securityContext permits running as UID 0 (root).",
                        snippet=stripped,
                        remediation="Set runAsNonRoot: true and specify a non-zero runAsUser.",
                    )
                )

            if is_cfn and re.match(r"^AccessControl\s*:\s*PublicRead(?:Write)?\b", stripped):
                findings.append(
                    self._make_finding(
                        rule_id="iac.cfn.public-s3-acl",
                        title="CloudFormation S3 bucket configured with public ACL",
                        cwe="CWE-732",
                        severity=Severity.HIGH,
                        confidence=0.95,
                        rel_path=rel_path,
                        lineno=lineno,
                        resource="AWS::S3::Bucket",
                        summary="S3 bucket AccessControl allows public read/write access.",
                        snippet=stripped,
                        remediation="Set AccessControl: Private and configure PublicAccessBlockConfiguration.",
                    )
                )

        return findings
