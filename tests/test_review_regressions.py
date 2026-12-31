"""Regression tests for SCA, IaC, SAST, Secrets, and Pentest scope review findings."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest

from purpleguard.engines.pentest import create_signed_scope
from purpleguard.engines.registry import run_scan
from purpleguard.gate import GatePolicy, evaluate_gate
from purpleguard.guardrails import (
    MAX_SCOPE_VALID_HOURS,
    GuardrailViolation,
    scope_key_fingerprint,
    sign_pentest_scope,
    validate_pentest_scope,
)
from purpleguard.reporters import format_terminal


class TestReviewRegressions(unittest.TestCase):
    # --- SCA ---
    def test_sca_warns_when_using_minimal_builtin_db_and_supports_osv_versions_list(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "requirements.txt").write_text(
                "django==2.2.0\nrequests==2.19.0\nflask==0.12\n",
                encoding="utf-8",
            )

            # Without --osv-db: uses bundled offline OSV snapshot and flags known CVEs
            report = run_scan(root, selected_engines=["sca"])
            sca_res = report.engine_results[0]
            self.assertTrue(
                any("bundled offline OSV snapshot" in n and "--osv-db" in n for n in sca_res.notes),
                sca_res.notes,
            )
            self.assertGreaterEqual(len(sca_res.findings), 3)
            term = format_terminal(report, evaluate_gate(report.findings, GatePolicy()))
            self.assertIn("requests@2.19.0", term)
            self.assertIn("django@2.2.0", term)
            self.assertIn("flask@0.12", term)

            # With --osv-db containing an advisory that ONLY lists affected[].versions
            osv_dir = root / "osv"
            osv_dir.mkdir()
            (osv_dir / "GHSA-requests-exact.json").write_text(
                json.dumps(
                    {
                        "id": "GHSA-x84v-xcm2-53pg",
                        "summary": "Requests Authorization header leak on redirect",
                        "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-200"]},
                        "affected": [
                            {
                                "package": {"ecosystem": "PyPI", "name": "requests"},
                                "versions": ["2.19.0", "2.19.1"],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            report_osv = run_scan(root, selected_engines=["sca"], sca_advisory_db=osv_dir)
            rule_ids = {f.rule_id for f in report_osv.findings}
            self.assertIn("sca.ghsa-x84v-xcm2-53pg", rule_ids)
            self.assertFalse(
                any(n.startswith("WARNING:") for n in report_osv.engine_results[0].notes)
            )

    # --- IaC ---
    def test_iac_k8s_hostpath_latest_flow_yaml_and_reordered_rbac(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "deploy.yaml").write_text(
                "apiVersion: v1\n"
                "kind: Pod\n"
                "metadata:\n"
                "  name: bad-pod\n"
                "spec:\n"
                "  containers:\n"
                "  - name: app\n"
                "    image: nginx:latest\n"
                "    securityContext: {privileged: true}\n"
                "  volumes:\n"
                "  - name: sock\n"
                "    hostPath:\n"
                "      path: /var/run/docker.sock\n"
                "  - name: host-etc\n"
                "    hostPath:\n"
                "      path: /etc\n"
                "---\n"
                "apiVersion: rbac.authorization.k8s.io/v1\n"
                "roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}\n"
                "kind: RoleBinding\n"
                "metadata:\n"
                "  name: admin-bind\n",
                encoding="utf-8",
            )
            report = run_scan(root, selected_engines=["iac"])
            rule_ids = {f.rule_id for f in report.findings}
            self.assertIn("iac.k8s.latest-image-tag", rule_ids)
            self.assertIn("iac.k8s.privileged-container", rule_ids)
            self.assertIn("iac.k8s.hostpath-docker-sock", rule_ids)
            self.assertIn("iac.k8s.hostpath-volume", rule_ids)
            self.assertIn("iac.k8s.cluster-admin-binding", rule_ids)

    def test_iac_terraform_rds_public_and_wildcard_iam(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "main.tf").write_text(
                'resource "aws_db_instance" "prod" {\n'
                "  publicly_accessible = true\n"
                "}\n"
                'resource "aws_iam_policy" "admin" {\n'
                "  policy = jsonencode({\n"
                '    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]\n'
                "  })\n"
                "}\n",
                encoding="utf-8",
            )
            report = run_scan(root, selected_engines=["iac"])
            by_rule = {f.rule_id: f for f in report.findings}
            self.assertIn("iac.terraform.rds-publicly-accessible", by_rule)
            self.assertIn("iac.terraform.wildcard-iam", by_rule)
            self.assertEqual(by_rule["iac.terraform.wildcard-iam"].severity.value, "critical")

    # --- SAST ---
    def test_sast_js_go_java_cpp_and_python_shlex_quote(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "cmd.js").write_text(
                "const cp = require('child_process');\n"
                "cp.exec('ls ' + req.query.d);\n"
                "const m = /foo/.exec(req.query.d);\n",
                encoding="utf-8",
            )
            (root / "serve.go").write_text(
                "package main\n"
                "import \"net/http\"\n"
                "func h(w http.ResponseWriter, r *http.Request) {\n"
                "  p := r.URL.Query().Get(\"f\")\n"
                "  http.ServeFile(w, r, p)\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "Read.java").write_text(
                "import java.io.*;\n"
                "class Read {\n"
                "  void f(String userPath) throws Exception {\n"
                "    new FileInputStream(userPath);\n"
                '    new FileInputStream("static.txt");\n'
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "double_free.c").write_text(
                "#include <stdlib.h>\n"
                "void inner_free(void *p) { free(p); }\n"
                "void outer_free(void *p) { inner_free(p); }\n"
                "void caller(void) {\n"
                "    char *buf = (char *)malloc(64);\n"
                "    outer_free(buf);\n"
                "    free(buf);\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "safe_shell.py").write_text(
                "import shlex, subprocess\n"
                "def run_safe(arg: str):\n"
                '    subprocess.run(f"ls {shlex.quote(arg)}", shell=True)\n',
                encoding="utf-8",
            )

            report = run_scan(root, selected_engines=["sast"])
            rules_by_file: dict[str, set[str]] = {}
            for f in report.findings:
                rules_by_file.setdefault(f.location.path or "", set()).add(f.rule_id)

            self.assertIn("sast.js.cwe-078.command-injection", rules_by_file.get("cmd.js", set()))
            # Only cp.exec line, not regex .exec line
            js_cmd_findings = [
                f for f in report.findings if f.location.path == "cmd.js" and f.rule_id == "sast.js.cwe-078.command-injection"
            ]
            self.assertEqual(len(js_cmd_findings), 1)
            self.assertTrue(
                bool({"sast.go.cwe-022.path-traversal", "sast.go.taint.cwe-022.path-traversal"} & rules_by_file.get("serve.go", set()))
            )
            self.assertIn("sast.java.cwe-022.path-traversal", rules_by_file.get("Read.java", set()))
            self.assertIn("sast.cpp.cwe-415.double-free", rules_by_file.get("double_free.c", set()))
            self.assertNotIn("sast.cwe-078.command-injection", rules_by_file.get("safe_shell.py", set()))

    # --- Secrets ---
    def test_secrets_google_aiza_jwt_and_aws_secret_access_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Build synthetic high-entropy test tokens dynamically so repo secret scan stays clean
            google_key = "AIza" + "SyD8kLmN2pQr9TvWx4Yz7AbCd3EfGh6IjKl"
            jwt_tok = (
                "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
                "eyJzdWIiOiI5ODc2NTQzMjEwIiwicm9sZSI6ImFkbWluIn0."
                "k8LmN2pQr9TvWx4Yz7AbCd3EfGh6IjKlMnOpQrStUvW"
            )
            aws_secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYz9kLmN2pQr"
            (root / "cfg.env").write_text(
                f"GOOGLE_API_KEY={google_key}\n"
                f"AUTH_JWT={jwt_tok}\n"
                f"AWS_SECRET_ACCESS_KEY={aws_secret}\n",
                encoding="utf-8",
            )
            report = run_scan(root, selected_engines=["secrets"])
            rule_ids = {f.rule_id for f in report.findings}
            self.assertIn("secrets.google-api-key", rule_ids)
            self.assertIn("secrets.jwt-token", rule_ids)
            self.assertIn("secrets.aws-secret-access-key", rule_ids)
            # Ensure strict redaction
            serialized = json.dumps([f.to_dict() for f in report.findings])
            for raw in (google_key, jwt_tok, aws_secret):
                self.assertNotIn(raw, serialized)

    # --- Pentest scope ---
    def test_pentest_scope_max_validity_and_key_id(self) -> None:
        key_hex = "a1b2c3d4" * 8
        with tempfile.TemporaryDirectory() as tmp:
            scope_path = Path(tmp) / "scope.json"
            with self.assertRaises(GuardrailViolation):
                create_signed_scope(
                    targets=["http://127.0.0.1:8080"],
                    allowed_methods=["GET"],
                    signer="sec@example.com",
                    valid_hours=876000,
                    key_hex=key_hex,
                    output_path=scope_path,
                )

            scope = create_signed_scope(
                targets=["http://127.0.0.1:8080"],
                allowed_methods=["GET"],
                signer="sec@example.com",
                valid_hours=24,
                key_hex=key_hex,
                output_path=scope_path,
            )
            self.assertEqual(scope["key_id"], scope_key_fingerprint(key_hex))
            validated = validate_pentest_scope(scope_path, key_hex=key_hex)
            self.assertEqual(validated["key_id"], scope_key_fingerprint(key_hex))

            # Hand-crafted 100-year scope signed with the real key must still be rejected
            now = datetime.now(timezone.utc)
            long_scope = {
                "schema_version": "1.0",
                "key_id": scope_key_fingerprint(key_hex),
                "targets": ["http://127.0.0.1:8080"],
                "allowed_methods": ["GET"],
                "signer": "sec@example.com",
                "issued_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "expires_at": (now + timedelta(hours=MAX_SCOPE_VALID_HOURS + 48)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
            long_scope["signature"] = sign_pentest_scope(long_scope, key_hex)
            scope_path.write_text(json.dumps(long_scope), encoding="utf-8")
            with self.assertRaises(GuardrailViolation):
                validate_pentest_scope(scope_path, key_hex=key_hex, now=now)


if __name__ == "__main__":
    unittest.main()
