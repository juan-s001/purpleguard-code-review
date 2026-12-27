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
    description = "Infrastructure-as-Code scanner (Terraform + graph checks, Dockerfile, Kubernetes PSS, CloudFormation)"

    def run(self, context: ScanContext) -> EngineResult:
        findings: list[Finding] = []
        errors: list[str] = []
        root = context.target.resolve()
        tf_files: list[tuple[Path, str]] = []

        for file_path in context.files:
            rel_path = (
                file_path.name
                if root.is_file()
                else file_path.resolve().relative_to(root).as_posix()
            )
            suffix = file_path.suffix.lower()

            if suffix == ".tf":
                tf_files.append((file_path, rel_path))
                findings.extend(self._scan_terraform(file_path, rel_path, errors))
            elif _is_dockerfile(file_path):
                findings.extend(self._scan_dockerfile(file_path, rel_path, errors))
            elif suffix in (".yaml", ".yml"):
                findings.extend(self._scan_yaml(file_path, rel_path, errors))

        if tf_files:
            findings.extend(self._scan_terraform_graph(tf_files))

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

        text = "\n".join(lines)
        has_wildcard_resource = bool(
            re.search(
                r'"Resource"\s*:\s*(?:"\*"|\[\s*"\*"\s*\])|\bResource\s*=\s*(?:"\*"|\[\s*"\*"\s*\])|\bresources\s*=\s*\[\s*"\*"\s*\]',
                text,
            )
        )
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

            if re.search(r'\bhttp_tokens\s*=\s*"optional"', stripped):
                findings.append(
                    self._make_finding(
                        rule_id="iac.terraform.imdsv2-not-required",
                        title="EC2 instance metadata does not enforce IMDSv2",
                        cwe="CWE-918",
                        severity=Severity.MEDIUM,
                        confidence=0.92,
                        rel_path=rel_path,
                        lineno=lineno,
                        resource=current_resource,
                        summary='http_tokens = "optional" allows SSRF attacks to read instance credentials via IMDSv1.',
                        snippet=stripped,
                        remediation='Set metadata_options { http_tokens = "required" } to enforce IMDSv2.',
                    )
                )

            if re.search(r'\bpublicly_accessible\s*=\s*true\b', stripped):
                findings.append(
                    self._make_finding(
                        rule_id="iac.terraform.rds-publicly-accessible",
                        title="RDS database instance is publicly accessible",
                        cwe="CWE-284",
                        severity=Severity.HIGH,
                        confidence=0.95,
                        rel_path=rel_path,
                        lineno=lineno,
                        resource=current_resource,
                        summary="publicly_accessible = true exposes the database endpoint to the public internet.",
                        snippet=stripped,
                        remediation="Set publicly_accessible = false and place the RDS instance in private subnets.",
                    )
                )

            if re.search(
                r'"Action"\s*:\s*(?:"\*"|\[\s*"\*"\s*\])|\bAction\s*=\s*(?:"\*"|\[\s*"\*"\s*\])|\bactions\s*=\s*\[\s*"\*"\s*\]',
                stripped,
            ):
                sev = Severity.CRITICAL if has_wildcard_resource else Severity.HIGH
                title = (
                    "Overly permissive wildcard IAM policy (Action '*' on Resource '*')"
                    if has_wildcard_resource
                    else "Overly permissive wildcard IAM Action ('*')"
                )
                findings.append(
                    self._make_finding(
                        rule_id="iac.terraform.wildcard-iam",
                        title=title,
                        cwe="CWE-269",
                        severity=sev,
                        confidence=0.92 if has_wildcard_resource else 0.88,
                        rel_path=rel_path,
                        lineno=lineno,
                        resource=current_resource,
                        summary="IAM policy grants unrestricted wildcard actions"
                        + (" across all resources ('*')." if has_wildcard_resource else "."),
                        snippet=stripped,
                        remediation="Apply least privilege by listing only required IAM actions and specific resource ARNs.",
                    )
                )

        return findings

    def _scan_terraform_graph(self, tf_files: list[tuple[Path, str]]) -> list[Finding]:
        """Cross-resource Terraform graph checks (e.g., S3 buckets missing public access block or encryption)."""
        s3_buckets: list[tuple[str, int, str, str]] = []  # (rel_path, lineno, addr, snippet)
        all_tf_text_parts: list[str] = []

        for path, rel_path in tf_files:
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            all_tf_text_parts.append(text)
            for lineno, line in enumerate(text.splitlines(), start=1):
                m = _TF_RESOURCE_RE.match(line)
                if m and m.group(1) == "aws_s3_bucket":
                    s3_buckets.append((rel_path, lineno, f"aws_s3_bucket.{m.group(2)}", line.strip()))

        if not s3_buckets:
            return []

        combined = "\n".join(all_tf_text_parts)
        findings: list[Finding] = []
        for rel_path, lineno, addr, snippet in s3_buckets:
            has_pab = bool(
                re.search(
                    r'resource\s+"aws_s3_bucket_public_access_block"[\s\S]*?' + re.escape(addr),
                    combined,
                )
            )
            if not has_pab:
                findings.append(
                    self._make_finding(
                        rule_id="iac.terraform.s3-missing-public-access-block",
                        title=f"S3 bucket '{addr}' missing aws_s3_bucket_public_access_block",
                        cwe="CWE-732",
                        severity=Severity.MEDIUM,
                        confidence=0.90,
                        rel_path=rel_path,
                        lineno=lineno,
                        resource=addr,
                        summary=f"No companion aws_s3_bucket_public_access_block resource references {addr}.",
                        snippet=snippet,
                        remediation=f"Add an aws_s3_bucket_public_access_block referencing {addr}.id with all four block_* flags set to true.",
                    )
                )

            has_sse = bool(
                re.search(
                    r'resource\s+"aws_s3_bucket_server_side_encryption_configuration"[\s\S]*?'
                    + re.escape(addr),
                    combined,
                )
            )
            if not has_sse:
                findings.append(
                    self._make_finding(
                        rule_id="iac.terraform.s3-missing-encryption",
                        title=f"S3 bucket '{addr}' missing server-side encryption configuration",
                        cwe="CWE-311",
                        severity=Severity.MEDIUM,
                        confidence=0.88,
                        rel_path=rel_path,
                        lineno=lineno,
                        resource=addr,
                        summary=f"No companion aws_s3_bucket_server_side_encryption_configuration references {addr}.",
                        snippet=snippet,
                        remediation=f"Add an aws_s3_bucket_server_side_encryption_configuration resource for {addr}.",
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
                img_match = re.match(r"^\s*FROM\s+(?:--\S+\s+)*(\S+)", stripped, re.IGNORECASE)
                if img_match:
                    img = img_match.group(1)
                    if img.lower() != "scratch" and "@sha256:" not in img and (
                        img.endswith(":latest") or ":" not in img
                    ):
                        findings.append(
                            self._make_finding(
                                rule_id="iac.dockerfile.latest-tag",
                                title="Dockerfile base image uses unpinned or :latest tag",
                                cwe="CWE-829",
                                severity=Severity.MEDIUM,
                                confidence=0.88,
                                rel_path=rel_path,
                                lineno=lineno,
                                resource="dockerfile.from",
                                summary=f"Base image '{img}' is not pinned to a version tag or SHA-256 digest.",
                                snippet=stripped,
                                remediation="Pin the base image to an explicit version tag and/or immutable @sha256 digest.",
                            )
                        )

            if re.match(r"^\s*ADD\s+https?://", stripped, re.IGNORECASE):
                findings.append(
                    self._make_finding(
                        rule_id="iac.dockerfile.add-remote-url",
                        title="Dockerfile ADD fetches remote URL without integrity check",
                        cwe="CWE-829",
                        severity=Severity.MEDIUM,
                        confidence=0.90,
                        rel_path=rel_path,
                        lineno=lineno,
                        resource="dockerfile.add",
                        summary="ADD with remote URLs skips checksum verification and inflates image layers.",
                        snippet=stripped,
                        remediation="Use RUN curl/wget with explicit SHA-256 checksum verification instead of ADD.",
                    )
                )

            if re.search(r"\bchmod\s+(?:-R\s+)?0?777\b", stripped):
                findings.append(
                    self._make_finding(
                        rule_id="iac.dockerfile.chmod-777",
                        title="World-writable permissions (chmod 777) in Dockerfile",
                        cwe="CWE-732",
                        severity=Severity.HIGH,
                        confidence=0.92,
                        rel_path=rel_path,
                        lineno=lineno,
                        resource="dockerfile.run",
                        summary="chmod 777 grants read/write/execute permissions to all users.",
                        snippet=stripped,
                        remediation="Apply least-privilege permissions (e.g., 755 for executables, 644/600 for data).",
                    )
                )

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

        if has_from and not any(
            ln.strip().upper().startswith("HEALTHCHECK ") for ln in lines
        ):
            findings.append(
                self._make_finding(
                    rule_id="iac.dockerfile.healthcheck-missing",
                    title="Dockerfile missing HEALTHCHECK instruction",
                    cwe="CWE-703",
                    severity=Severity.LOW,
                    confidence=0.82,
                    rel_path=rel_path,
                    lineno=first_from_line,
                    resource="dockerfile.healthcheck",
                    summary="No HEALTHCHECK instruction defined (CIS Docker Benchmark 4.6).",
                    snippet=lines[first_from_line - 1].strip(),
                    remediation="Add a HEALTHCHECK CMD instruction to detect unresponsive containers.",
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

        # Split multi-document YAML on `---` while keeping original 1-based line numbers.
        docs: list[list[tuple[int, str]]] = [[]]
        for lineno, line in enumerate(text.splitlines(), start=1):
            if line.strip() == "---":
                if docs[-1]:
                    docs.append([])
                continue
            docs[-1].append((lineno, line))

        # Helper prefix allowing block-style (`key:`), list item (`- key:`), or flow-style (`{key:`, `, key:`).
        _KV = r"(?:^|[\s{,\-])"

        for doc in docs:
            if not doc:
                continue
            doc_text = "\n".join(line for _, line in doc)
            doc_is_k8s = is_k8s and ("apiVersion:" in doc_text or "kind:" in doc_text)
            doc_is_cfn = is_cfn and ("AWSTemplateFormatVersion" in doc_text or "AWS::" in doc_text or not doc_is_k8s)

            # Resolve document-level Kubernetes kind up-front so key order never hides RBAC/workload rules.
            # Prefer a top-level (indent 0) `kind:` over nested `roleRef.kind` / `subjects[].kind`.
            doc_kind: str | None = None
            for _, raw_line in doc:
                m_top_kind = re.match(r"^kind\s*:\s*[\"']?([A-Za-z0-9_.\-]+)[\"']?", raw_line)
                if m_top_kind:
                    doc_kind = m_top_kind.group(1)
                    break
            if doc_kind is None:
                for _, raw_line in doc:
                    m_any_kind = re.search(_KV + r"kind\s*:\s*[\"']?([A-Za-z0-9_.\-]+)[\"']?", raw_line)
                    if m_any_kind:
                        doc_kind = m_any_kind.group(1)
                        break

            in_hostpath_indent: int | None = None
            hostpath_line: int | None = None
            hostpath_snippet: str = ""
            hostpath_docker_emitted = False

            def _flush_hostpath() -> None:
                nonlocal in_hostpath_indent, hostpath_line, hostpath_snippet, hostpath_docker_emitted
                if hostpath_line is not None and not hostpath_docker_emitted:
                    findings.append(
                        self._make_finding(
                            rule_id="iac.k8s.hostpath-volume",
                            title="Kubernetes workload mounts hostPath volume",
                            cwe="CWE-250",
                            severity=Severity.HIGH,
                            confidence=0.92,
                            rel_path=rel_path,
                            lineno=hostpath_line,
                            resource=doc_kind or "k8s.workload",
                            summary="Mounting a hostPath volume exposes the underlying node filesystem to the container.",
                            snippet=hostpath_snippet,
                            remediation="Use emptyDir, ConfigMap, Secret, or a PersistentVolumeClaim instead of hostPath.",
                        )
                    )
                in_hostpath_indent = None
                hostpath_line = None
                hostpath_snippet = ""
                hostpath_docker_emitted = False

            for lineno, line in doc:
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                indent = len(line) - len(line.lstrip(" "))

                if in_hostpath_indent is not None and indent <= in_hostpath_indent:
                    _flush_hostpath()

                if doc_is_k8s and re.search(_KV + r"privileged\s*:\s*true\b", stripped, re.IGNORECASE):
                    findings.append(
                        self._make_finding(
                            rule_id="iac.k8s.privileged-container",
                            title="Kubernetes container runs in privileged mode",
                            cwe="CWE-250",
                            severity=Severity.CRITICAL,
                            confidence=0.96,
                            rel_path=rel_path,
                            lineno=lineno,
                            resource=doc_kind or "k8s.workload",
                            summary="securityContext.privileged: true grants full host capabilities.",
                            snippet=stripped,
                            remediation="Set privileged: false and drop unnecessary Linux capabilities.",
                        )
                    )

                if doc_is_k8s and re.search(_KV + r"(?:runAsUser\s*:\s*0\b|runAsNonRoot\s*:\s*false\b)", stripped, re.IGNORECASE):
                    findings.append(
                        self._make_finding(
                            rule_id="iac.k8s.run-as-root",
                            title="Kubernetes container configured to run as root",
                            cwe="CWE-250",
                            severity=Severity.HIGH,
                            confidence=0.92,
                            rel_path=rel_path,
                            lineno=lineno,
                            resource=doc_kind or "k8s.workload",
                            summary="Container securityContext permits running as UID 0 (root).",
                            snippet=stripped,
                            remediation="Set runAsNonRoot: true and specify a non-zero runAsUser.",
                        )
                    )

                if doc_is_k8s and re.search(_KV + r"(?:hostNetwork|hostPID|hostIPC)\s*:\s*true\b", stripped, re.IGNORECASE):
                    findings.append(
                        self._make_finding(
                            rule_id="iac.k8s.host-namespace",
                            title="Kubernetes workload shares host namespace",
                            cwe="CWE-250",
                            severity=Severity.HIGH,
                            confidence=0.94,
                            rel_path=rel_path,
                            lineno=lineno,
                            resource=doc_kind or "k8s.workload",
                            summary="Sharing hostNetwork/hostPID/hostIPC breaks container isolation.",
                            snippet=stripped,
                            remediation="Remove hostNetwork/hostPID/hostIPC or set them to false.",
                        )
                    )

                if doc_is_k8s and re.search(_KV + r"allowPrivilegeEscalation\s*:\s*true\b", stripped, re.IGNORECASE):
                    findings.append(
                        self._make_finding(
                            rule_id="iac.k8s.privilege-escalation",
                            title="Kubernetes container allows privilege escalation",
                            cwe="CWE-269",
                            severity=Severity.HIGH,
                            confidence=0.94,
                            rel_path=rel_path,
                            lineno=lineno,
                            resource=doc_kind or "k8s.workload",
                            summary="allowPrivilegeEscalation: true permits setuid/capability escalation.",
                            snippet=stripped,
                            remediation="Set securityContext.allowPrivilegeEscalation: false.",
                        )
                    )

                if doc_is_k8s and re.search(_KV + r"readOnlyRootFilesystem\s*:\s*false\b", stripped, re.IGNORECASE):
                    findings.append(
                        self._make_finding(
                            rule_id="iac.k8s.writable-rootfs",
                            title="Kubernetes container uses writable root filesystem",
                            cwe="CWE-732",
                            severity=Severity.MEDIUM,
                            confidence=0.90,
                            rel_path=rel_path,
                            lineno=lineno,
                            resource=doc_kind or "k8s.workload",
                            summary="readOnlyRootFilesystem: false allows runtime binary/config tampering.",
                            snippet=stripped,
                            remediation="Set securityContext.readOnlyRootFilesystem: true and mount emptyDir for temp paths.",
                        )
                    )

                if doc_is_k8s and re.search(_KV + r"hostPath\s*:", stripped):
                    if re.search(r"(?:docker\.sock|containerd\.sock|crio\.sock)", stripped):
                        findings.append(
                            self._make_finding(
                                rule_id="iac.k8s.hostpath-docker-sock",
                                title="Kubernetes workload mounts container runtime socket via hostPath",
                                cwe="CWE-250",
                                severity=Severity.CRITICAL,
                                confidence=0.98,
                                rel_path=rel_path,
                                lineno=lineno,
                                resource=doc_kind or "k8s.workload",
                                summary="Mounting docker.sock/containerd.sock via hostPath grants root-equivalent control over the node.",
                                snippet=stripped,
                                remediation="Remove the hostPath container runtime socket mount.",
                            )
                        )
                    elif "{" in stripped and "}" in stripped:
                        findings.append(
                            self._make_finding(
                                rule_id="iac.k8s.hostpath-volume",
                                title="Kubernetes workload mounts hostPath volume",
                                cwe="CWE-250",
                                severity=Severity.HIGH,
                                confidence=0.92,
                                rel_path=rel_path,
                                lineno=lineno,
                                resource=doc_kind or "k8s.workload",
                                summary="Mounting a hostPath volume exposes the underlying node filesystem to the container.",
                                snippet=stripped,
                                remediation="Use emptyDir, ConfigMap, Secret, or a PersistentVolumeClaim instead of hostPath.",
                            )
                        )
                    else:
                        in_hostpath_indent = indent
                        hostpath_line = lineno
                        hostpath_snippet = stripped
                        hostpath_docker_emitted = False

                elif doc_is_k8s and in_hostpath_indent is not None and re.search(
                    r"(?:docker\.sock|containerd\.sock|crio\.sock)", stripped
                ):
                    hostpath_docker_emitted = True
                    findings.append(
                        self._make_finding(
                            rule_id="iac.k8s.hostpath-docker-sock",
                            title="Kubernetes workload mounts container runtime socket via hostPath",
                            cwe="CWE-250",
                            severity=Severity.CRITICAL,
                            confidence=0.98,
                            rel_path=rel_path,
                            lineno=lineno,
                            resource=doc_kind or "k8s.workload",
                            summary="Mounting docker.sock/containerd.sock via hostPath grants root-equivalent control over the node.",
                            snippet=stripped,
                            remediation="Remove the hostPath container runtime socket mount.",
                        )
                    )

                if doc_is_k8s:
                    m_img = re.search(_KV + r"image\s*:\s*[\"']?([^\s,\"'}\]]+)[\"']?", stripped)
                    if m_img:
                        img = m_img.group(1)
                        # Ignore variable/Helm template placeholders and digest-pinned images
                        if (
                            not img.startswith(("$", "{", "<"))
                            and "@sha256:" not in img
                            and (img.endswith(":latest") or ":" not in img.rsplit("/", 1)[-1])
                        ):
                            findings.append(
                                self._make_finding(
                                    rule_id="iac.k8s.latest-image-tag",
                                    title="Kubernetes container image uses unpinned or :latest tag",
                                    cwe="CWE-829",
                                    severity=Severity.MEDIUM,
                                    confidence=0.88,
                                    rel_path=rel_path,
                                    lineno=lineno,
                                    resource=doc_kind or "k8s.workload",
                                    summary=f"Container image '{img}' is not pinned to an immutable version tag or @sha256 digest.",
                                    snippet=stripped,
                                    remediation="Pin the container image to an explicit release tag and/or @sha256 digest.",
                                )
                            )

                if (
                    doc_is_k8s
                    and doc_kind in ("ClusterRoleBinding", "RoleBinding")
                    and re.search(_KV + r"name\s*:\s*[\"']?cluster-admin[\"']?(?:\s|[},]|$)", stripped)
                ):
                    findings.append(
                        self._make_finding(
                            rule_id="iac.k8s.cluster-admin-binding",
                            title="Kubernetes RBAC binds overly privileged cluster-admin role",
                            cwe="CWE-269",
                            severity=Severity.CRITICAL,
                            confidence=0.95,
                            rel_path=rel_path,
                            lineno=lineno,
                            resource=doc_kind,
                            summary="Binding cluster-admin grants unrestricted cluster-wide administrative access.",
                            snippet=stripped,
                            remediation="Create a least-privilege Role/ClusterRole scoped to specific resources and verbs.",
                        )
                    )

                if doc_is_cfn and re.search(_KV + r"AccessControl\s*:\s*[\"']?PublicRead(?:Write)?[\"']?\b", stripped):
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

                if doc_is_cfn and re.search(_KV + r"CidrIp\s*:\s*['\"]?0\.0\.0\.0/0['\"]?(?:\s|[},]|$)", stripped):
                    findings.append(
                        self._make_finding(
                            rule_id="iac.cfn.open-cidr-ingress",
                            title="CloudFormation SecurityGroup allows 0.0.0.0/0 ingress",
                            cwe="CWE-284",
                            severity=Severity.HIGH,
                            confidence=0.90,
                            rel_path=rel_path,
                            lineno=lineno,
                            resource="AWS::EC2::SecurityGroup",
                            summary="Security group ingress rule allows traffic from any IPv4 address.",
                            snippet=stripped,
                            remediation="Restrict CidrIp to specific trusted CIDRs or security group references.",
                        )
                    )

                if doc_is_cfn and re.search(_KV + r"(?:Storage)?Encrypted\s*:\s*false\b", stripped, re.IGNORECASE):
                    findings.append(
                        self._make_finding(
                            rule_id="iac.cfn.unencrypted-storage",
                            title="CloudFormation storage encryption explicitly disabled",
                            cwe="CWE-311",
                            severity=Severity.MEDIUM,
                            confidence=0.92,
                            rel_path=rel_path,
                            lineno=lineno,
                            resource="AWS::Storage",
                            summary="Storage resource explicitly disables encryption at rest.",
                            snippet=stripped,
                            remediation="Set StorageEncrypted: true / Encrypted: true with a KMS key.",
                        )
                    )

                if doc_is_cfn and re.search(_KV + r"Action\s*:\s*['\"]?\*['\"]?(?:\s|[},]|$)", stripped):
                    findings.append(
                        self._make_finding(
                            rule_id="iac.cfn.wildcard-iam",
                            title="CloudFormation IAM policy grants wildcard Action '*'",
                            cwe="CWE-269",
                            severity=Severity.HIGH,
                            confidence=0.90,
                            rel_path=rel_path,
                            lineno=lineno,
                            resource="AWS::IAM::Policy",
                            summary="Wildcard IAM Action '*' violates least privilege.",
                            snippet=stripped,
                            remediation="Replace '*' with the specific IAM actions required by the workload.",
                        )
                    )

            if in_hostpath_indent is not None:
                _flush_hostpath()

            # CIS Kubernetes Benchmark controls (dangerous capabilities & missing seccompProfile)
            if doc_is_k8s:
                _DANGEROUS_CAPS = r"\b(?:ALL|SYS_ADMIN|NET_ADMIN|SYS_PTRACE|DAC_OVERRIDE|SYS_MODULE)\b"
                for lineno, line in doc:
                    stripped = line.strip()
                    if stripped.startswith("#"):
                        continue
                    if re.search(r"^\s*-\s*[\"']?(?:ALL|SYS_ADMIN|NET_ADMIN|SYS_PTRACE|DAC_OVERRIDE|SYS_MODULE)[\"']?\s*$", line) or (
                        re.search(r"\badd\s*:\s*\[", stripped) and re.search(_DANGEROUS_CAPS, stripped)
                    ):
                        findings.append(
                            self._make_finding(
                                rule_id="iac.k8s.dangerous-capabilities",
                                title="Kubernetes container adds dangerous Linux capability",
                                cwe="CWE-250",
                                severity=Severity.HIGH,
                                confidence=0.92,
                                rel_path=rel_path,
                                lineno=lineno,
                                resource=doc_kind or "k8s.workload",
                                summary="Adding privileged Linux capabilities (ALL/SYS_ADMIN/NET_ADMIN/SYS_PTRACE/etc.) weakens container isolation.",
                                snippet=stripped,
                                remediation="Drop ALL capabilities and add back only the minimal required set.",
                            )
                        )
                if doc_kind in ("Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob") and "seccompProfile" not in doc_text:
                    findings.append(
                        self._make_finding(
                            rule_id="iac.k8s.missing-seccomp-profile",
                            title="Kubernetes workload missing seccompProfile",
                            cwe="CWE-250",
                            severity=Severity.LOW,
                            confidence=0.84,
                            rel_path=rel_path,
                            lineno=doc[0][0],
                            resource=doc_kind,
                            summary="Workload does not declare securityContext.seccompProfile (CIS Kubernetes Benchmark 5.7.2).",
                            snippet=doc[0][1].strip(),
                            remediation="Set securityContext.seccompProfile.type: RuntimeDefault.",
                        )
                    )

        return findings
