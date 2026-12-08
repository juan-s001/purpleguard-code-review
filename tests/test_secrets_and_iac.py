"""Tests for Secrets engine (including strict non-leakage/redaction) and IaC engine."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from purpleguard.baseline import create_baseline
from purpleguard.engines.iac import IaCEngine
from purpleguard.engines.registry import run_scan
from purpleguard.engines.secrets import SecretsEngine
from purpleguard.gate import GatePolicy, evaluate_gate
from purpleguard.models import ScanContext
from purpleguard.reporters import format_json, format_markdown, format_sarif, format_terminal

# Construct synthetic test tokens at runtime so static scanners on this repo don't flag test fixtures.
FAKE_AWS_KEY = "AKIA" + "9Q8W7E6R5T4Y3U2I"
FAKE_GH_PAT = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
FAKE_STRIPE_KEY = "sk_live_" + "9876543210abcdefghijklmnop"
FAKE_HIGH_ENTROPY = "X9k!mP2$vL8qR4wZ7nB5cT1y"


class TestSecretsEngine(unittest.TestCase):
    def test_detects_secrets_and_never_leaks_raw_values_anywhere(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / "config.py"
            cfg.write_text(
                "\n".join(
                    [
                        f'AWS_KEY = "{FAKE_AWS_KEY}"',
                        f'GITHUB_TOKEN = "{FAKE_GH_PAT}"',
                        f'STRIPE_KEY = "{FAKE_STRIPE_KEY}"',
                        f'api_key = "{FAKE_HIGH_ENTROPY}"',
                        'EXAMPLE_KEY = "changeme_example_placeholder_12345"',
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            report = run_scan(root, selected_engines=["secrets"])
            rule_ids = {f.rule_id for f in report.findings}
            self.assertIn("secrets.aws-access-key", rule_ids)
            self.assertIn("secrets.github-pat", rule_ids)
            self.assertIn("secrets.stripe-live-key", rule_ids)
            self.assertIn("secrets.generic-assignment", rule_ids)
            # Placeholder must not trigger
            self.assertEqual(len(report.findings), 4)
            self.assertTrue(all(f.remediation.rotate_first for f in report.findings))

            gate = evaluate_gate(report.findings, GatePolicy())
            baseline_path = create_baseline(report.findings, root / "baseline.json")

            outputs = [
                format_terminal(report, gate),
                format_json(report, gate),
                format_sarif(report),
                format_markdown(report, gate),
                baseline_path.read_text(encoding="utf-8"),
            ]
            for secret in (FAKE_AWS_KEY, FAKE_GH_PAT, FAKE_STRIPE_KEY, FAKE_HIGH_ENTROPY):
                for rendered in outputs:
                    self.assertNotIn(secret, rendered)

    def test_ignores_placeholders_and_inline_ignore_marker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            f = root / "safe.env"
            f.write_text(
                'API_KEY="your_api_key_placeholder_here"\n'
                f'TOKEN="{FAKE_GH_PAT}"  # purpleguard:ignore-secret\n',
                encoding="utf-8",
            )
            res = SecretsEngine().run(ScanContext(target=root, files=[f]))
            self.assertEqual(res.findings, [])


class TestIaCEngine(unittest.TestCase):
    def test_terraform_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tf = root / "main.tf"
            tf.write_text(
                'resource "aws_s3_bucket" "logs" {\n'
                '  acl = "public-read"\n'
                '  encrypted = false\n'
                "}\n"
                'resource "aws_security_group" "web" {\n'
                '  cidr_blocks = ["0.0.0.0/0"]\n'
                "}\n",
                encoding="utf-8",
            )
            res = IaCEngine().run(ScanContext(target=root, files=[tf]))
            rules = {f.rule_id for f in res.findings}
            self.assertEqual(
                rules,
                {
                    "iac.terraform.public-s3-acl",
                    "iac.terraform.unencrypted-storage",
                    "iac.terraform.open-cidr-ingress",
                    "iac.terraform.s3-missing-public-access-block",
                    "iac.terraform.s3-missing-encryption",
                },
            )
            s3 = next(f for f in res.findings if f.rule_id == "iac.terraform.public-s3-acl")
            self.assertEqual(s3.location.resource, "aws_s3_bucket.logs")

    def test_dockerfile_and_k8s_and_cfn_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            df = root / "Dockerfile"
            df.write_text(
                "FROM python:3.12-slim\n"
                "RUN curl -sSL https://example.com/install.sh | sh\n"
                f"ENV API_KEY={FAKE_GH_PAT}\n"
                "USER root\n",
                encoding="utf-8",
            )
            k8s = root / "deploy.yaml"
            k8s.write_text(
                "apiVersion: apps/v1\n"
                "kind: Deployment\n"
                "spec:\n"
                "  securityContext:\n"
                "    privileged: true\n"
                "    runAsNonRoot: false\n",
                encoding="utf-8",
            )
            cfn = root / "stack.yaml"
            cfn.write_text(
                "AWSTemplateFormatVersion: '2010-09-09'\n"
                "Resources:\n"
                "  MyBucket:\n"
                "    Type: AWS::S3::Bucket\n"
                "    Properties:\n"
                "      AccessControl: PublicRead\n",
                encoding="utf-8",
            )

            res = IaCEngine().run(ScanContext(target=root, files=[df, k8s, cfn]))
            rules = {f.rule_id for f in res.findings}
            self.assertIn("iac.dockerfile.root-user", rules)
            self.assertIn("iac.dockerfile.curl-pipe-shell", rules)
            self.assertIn("iac.dockerfile.hardcoded-secret-env", rules)
            self.assertIn("iac.k8s.privileged-container", rules)
            self.assertIn("iac.k8s.run-as-root", rules)
            self.assertIn("iac.cfn.public-s3-acl", rules)

            # Ensure Dockerfile secret finding is also redacted
            env_finding = next(
                f for f in res.findings if f.rule_id == "iac.dockerfile.hardcoded-secret-env"
            )
            self.assertNotIn(FAKE_GH_PAT, str(env_finding.to_dict()))


if __name__ == "__main__":
    unittest.main()
