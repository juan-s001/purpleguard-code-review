"""Tests for industry-standard engine upgrades: custom rules, git history secrets, IaC graph/PSS, SCA reachability, SARIF import."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from purpleguard.engines.iac import IaCEngine
from purpleguard.engines.registry import run_scan
from purpleguard.models import FindingStatus, ScanContext, Severity

FAKE_OPENAI_KEY = "sk-proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz9827364510"
FAKE_ANTHROPIC_KEY = "sk-ant-api03-" + "ZzYyXxWwVvUuTtSsRrQqPpOoNnMmLlKk9988"
FAKE_NPM_TOKEN = "npm_" + "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8"
FAKE_DB_PASS = "S3cur3Pr0dDbP@ss!"
FAKE_CUSTOM_TOK = "ACME_LIVE_" + "9f8e7d6c5b4a3210fedcba9876543210"


class TestIndustryStandardUpgrades(unittest.TestCase):
    def test_sast_custom_rules_and_new_cwes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "purpleguard.toml").write_text(
                "[[sast.custom_rules]]\n"
                'id = "sast.custom.no-legacy-crypto"\n'
                'title = "Forbidden legacy crypto wrapper"\n'
                'cwe = "CWE-327"\n'
                'severity = "high"\n'
                'languages = ["py"]\n'
                'pattern = "legacy_encrypt\\\\("\n',
                encoding="utf-8",
            )
            (root / "auth.py").write_text(
                "import tarfile, jwt\n"
                "def unpack(tar, dest):\n"
                "    tar.extractall(dest)\n"
                "def parse_tok(tok):\n"
                "    return jwt.decode(tok, options={'verify_signature': False})\n"
                "def enc(x):\n"
                "    return legacy_encrypt(x)\n",
                encoding="utf-8",
            )
            (root / "web.ts").write_text(
                "const payload = jwt.decode(token);\n"
                'obj["__proto__"] = injected;\n',
                encoding="utf-8",
            )

            report = run_scan(root, selected_engines=["sast"])
            rules = {f.rule_id for f in report.findings}
            self.assertIn("sast.cwe-022.zipslip", rules)
            self.assertIn("sast.cwe-347.jwt-no-verify", rules)
            self.assertIn("sast.custom.no-legacy-crypto", rules)
            self.assertIn("sast.js.cwe-347.jwt-no-verify", rules)
            self.assertIn("sast.js.cwe-1321.prototype-pollution", rules)

    def test_secrets_expanded_providers_custom_rule_and_git_history(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "-C", str(root), "init", "-b", "main"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "config", "user.email", "dev@example.com"], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.name", "Dev"], check=True)

            (root / "purpleguard.toml").write_text(
                "[[secrets.custom_rules]]\n"
                'id = "secrets.custom.acme-token"\n'
                'title = "Hardcoded ACME Internal Token"\n'
                'pattern = "(ACME_LIVE_[a-f0-9]{32})"\n'
                'severity = "critical"\n',
                encoding="utf-8",
            )
            # Commit a leaked OpenAI key, then delete it in a second commit
            (root / "leaked.env").write_text(f"OPENAI_KEY={FAKE_OPENAI_KEY}\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "."], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-m", "oops"], check=True, capture_output=True)

            # Remove OpenAI key from working tree and add other provider tokens
            (root / "leaked.env").write_text(
                f"ANTHROPIC_KEY={FAKE_ANTHROPIC_KEY}\n"
                f"NPM_TOKEN={FAKE_NPM_TOKEN}\n"
                f"DATABASE_URL=postgres://admin:{FAKE_DB_PASS}@db.internal:5432/prod\n"
                f"ACME={FAKE_CUSTOM_TOK}\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(root), "add", "leaked.env"], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-m", "rotate"], check=True, capture_output=True)

            report = run_scan(root, selected_engines=["secrets"], scan_git_history=True, git_max_commits=10)
            rules = {f.rule_id for f in report.findings}
            self.assertIn("secrets.openai-api-key", rules)  # Caught from git history!
            self.assertIn("secrets.anthropic-api-key", rules)
            self.assertIn("secrets.npm-token", rules)
            self.assertIn("secrets.db-connection-uri", rules)
            self.assertIn("secrets.custom.acme-token", rules)

            # Strict non-leakage across all findings
            serialized = json.dumps([f.to_dict() for f in report.findings])
            for raw in (FAKE_OPENAI_KEY, FAKE_ANTHROPIC_KEY, FAKE_NPM_TOKEN, FAKE_DB_PASS, FAKE_CUSTOM_TOK):
                self.assertNotIn(raw, serialized)

    def test_iac_terraform_graph_k8s_pss_dockerfile_and_cfn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Bucket WITH companion public access block & encryption -> graph rules should NOT fire
            tf_safe = root / "safe.tf"
            tf_safe.write_text(
                'resource "aws_s3_bucket" "good" {}\n'
                'resource "aws_s3_bucket_public_access_block" "good_pab" {\n'
                "  bucket = aws_s3_bucket.good.id\n"
                "}\n"
                'resource "aws_s3_bucket_server_side_encryption_configuration" "good_sse" {\n'
                "  bucket = aws_s3_bucket.good.id\n"
                "}\n",
                encoding="utf-8",
            )
            res_safe = IaCEngine().run(ScanContext(target=root, files=[tf_safe]))
            self.assertEqual(res_safe.findings, [])

            # K8s PSS + Dockerfile + CFN violations
            k8s = root / "pod.yaml"
            k8s.write_text(
                "apiVersion: rbac.authorization.k8s.io/v1\n"
                "kind: ClusterRoleBinding\n"
                "roleRef:\n"
                "  name: cluster-admin\n"
                "---\n"
                "apiVersion: v1\n"
                "kind: Pod\n"
                "spec:\n"
                "  hostNetwork: true\n"
                "  containers:\n"
                "    - securityContext:\n"
                "        allowPrivilegeEscalation: true\n"
                "        readOnlyRootFilesystem: false\n",
                encoding="utf-8",
            )
            df = root / "Dockerfile"
            df.write_text(
                "FROM python:latest\n"
                "ADD https://example.com/app.tar.gz /app/\n"
                "RUN chmod 777 /app\n"
                "USER appuser\n",
                encoding="utf-8",
            )
            cfn = root / "net.yaml"
            cfn.write_text(
                "AWSTemplateFormatVersion: '2010-09-09'\n"
                "Resources:\n"
                "  SG:\n"
                "    Type: AWS::EC2::SecurityGroup\n"
                "    Properties:\n"
                "      CidrIp: 0.0.0.0/0\n"
                "      StorageEncrypted: false\n"
                "      Action: '*'\n",
                encoding="utf-8",
            )

            res = IaCEngine().run(ScanContext(target=root, files=[k8s, df, cfn]))
            rules = {f.rule_id for f in res.findings}
            self.assertIn("iac.k8s.cluster-admin-binding", rules)
            self.assertIn("iac.k8s.host-namespace", rules)
            self.assertIn("iac.k8s.privilege-escalation", rules)
            self.assertIn("iac.k8s.writable-rootfs", rules)
            self.assertIn("iac.dockerfile.latest-tag", rules)
            self.assertIn("iac.dockerfile.add-remote-url", rules)
            self.assertIn("iac.dockerfile.chmod-777", rules)
            self.assertIn("iac.cfn.open-cidr-ingress", rules)
            self.assertIn("iac.cfn.unencrypted-storage", rules)
            self.assertIn("iac.cfn.wildcard-iam", rules)

    def test_sca_reachability_ranks_imported_vuln_above_lockfile_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Both PyYAML (imported as yaml) and urllib3 (NOT imported) are vulnerable
            (root / "requirements.txt").write_text(
                "PyYAML==5.3.1\nurllib3==1.26.10\n",
                encoding="utf-8",
            )
            (root / "loader.py").write_text("import yaml\n", encoding="utf-8")

            report = run_scan(root, selected_engines=["sca"])
            by_rule = {f.rule_id: f for f in report.findings}
            pyyaml_f = by_rule["sca.ghsa-8q59-q68h-6hv4"]
            urllib_f = by_rule["sca.ghsa-g4mx-q9vg-27p4"]

            self.assertEqual(pyyaml_f.location.symbol, "reachable")
            self.assertIn("[REACHABLE in loader.py]", pyyaml_f.evidence[0].summary)
            self.assertEqual(urllib_f.location.symbol, "lockfile-only")
            self.assertGreater(pyyaml_f.confidence, urllib_f.confidence)
            self.assertGreater(pyyaml_f.risk_score, urllib_f.risk_score)

    def test_external_sarif_import_correlates_into_confirmed_finding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(
                "def get_user(cursor, email):\n"
                "    return cursor.execute(f'SELECT * FROM users WHERE email = {email}')\n",
                encoding="utf-8",
            )
            semgrep_sarif = root / "semgrep.sarif"
            semgrep_sarif.write_text(
                json.dumps(
                    {
                        "version": "2.1.0",
                        "runs": [
                            {
                                "tool": {
                                    "driver": {
                                        "name": "Semgrep",
                                        "rules": [
                                            {
                                                "id": "python.lang.security.audit.formatted-sql-query",
                                                "shortDescription": {"text": "Formatted SQL query"},
                                                "properties": {"tags": ["CWE-89"]},
                                            }
                                        ],
                                    }
                                },
                                "results": [
                                    {
                                        "ruleId": "python.lang.security.audit.formatted-sql-query",
                                        "level": "error",
                                        "message": {"text": "SQL query built via f-string (CWE-89)"},
                                        "locations": [
                                            {
                                                "physicalLocation": {
                                                    "artifactLocation": {"uri": "app.py"},
                                                    "region": {"startLine": 2},
                                                }
                                            }
                                        ],
                                    }
                                ],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            report = run_scan(root, selected_engines=["sast"], import_sarif_paths=[semgrep_sarif])
            # PurpleGuard SAST + external Semgrep SARIF agree on (app.py:2, CWE-89) -> 1 CONFIRMED finding!
            self.assertEqual(len(report.findings), 1)
            f = report.findings[0]
            self.assertEqual(f.status, FindingStatus.CONFIRMED)
            self.assertEqual(set(f.engines), {"sast", "ext:semgrep"})
            self.assertGreater(f.confidence, 0.95)
            self.assertEqual(len(f.evidence), 2)


if __name__ == "__main__":
    unittest.main()
