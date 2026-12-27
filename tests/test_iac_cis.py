"""Paired misconfigured/hardened tests for CIS Kubernetes, Terraform, and Dockerfile IaC checks."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from purpleguard.engines.registry import run_scan


class TestIacCisControls(unittest.TestCase):
    def test_k8s_capabilities_and_seccomp_pairs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad = root / "bad.yaml"
            bad.write_text(
                "apiVersion: v1\n"
                "kind: Pod\n"
                "spec:\n"
                "  containers:\n"
                "  - name: app\n"
                "    image: nginx:1.27\n"
                "    securityContext:\n"
                "      capabilities:\n"
                "        add: [SYS_ADMIN, NET_ADMIN]\n",
                encoding="utf-8",
            )
            good = root / "good.yaml"
            good.write_text(
                "apiVersion: v1\n"
                "kind: Pod\n"
                "spec:\n"
                "  securityContext:\n"
                "    seccompProfile:\n"
                "      type: RuntimeDefault\n"
                "  containers:\n"
                "  - name: app\n"
                "    image: nginx:1.27\n"
                "    securityContext:\n"
                "      capabilities:\n"
                "        drop: [ALL]\n",
                encoding="utf-8",
            )
            bad_rules = {f.rule_id for f in run_scan(bad, selected_engines=["iac"]).findings}
            good_rules = {f.rule_id for f in run_scan(good, selected_engines=["iac"]).findings}
            self.assertIn("iac.k8s.dangerous-capabilities", bad_rules)
            self.assertIn("iac.k8s.missing-seccomp-profile", bad_rules)
            self.assertNotIn("iac.k8s.dangerous-capabilities", good_rules)
            self.assertNotIn("iac.k8s.missing-seccomp-profile", good_rules)

    def test_terraform_imdsv2_and_dockerfile_healthcheck_pairs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bad.tf").write_text(
                'resource "aws_instance" "web" {\n'
                "  metadata_options {\n"
                '    http_tokens = "optional"\n'
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "good.tf").write_text(
                'resource "aws_instance" "web" {\n'
                "  metadata_options {\n"
                '    http_tokens = "required"\n'
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "Dockerfile.bad").write_text(
                "FROM python:3.12-slim\n"
                "USER app\n"
                'CMD ["python3", "app.py"]\n',
                encoding="utf-8",
            )
            (root / "Dockerfile.good").write_text(
                "FROM python:3.12-slim\n"
                "USER app\n"
                'HEALTHCHECK CMD ["python3", "-c", "print(1)"]\n'
                'CMD ["python3", "app.py"]\n',
                encoding="utf-8",
            )
            self.assertIn(
                "iac.terraform.imdsv2-not-required",
                {f.rule_id for f in run_scan(root / "bad.tf", selected_engines=["iac"]).findings},
            )
            self.assertNotIn(
                "iac.terraform.imdsv2-not-required",
                {f.rule_id for f in run_scan(root / "good.tf", selected_engines=["iac"]).findings},
            )
            self.assertIn(
                "iac.dockerfile.healthcheck-missing",
                {f.rule_id for f in run_scan(root / "Dockerfile.bad", selected_engines=["iac"]).findings},
            )
            self.assertNotIn(
                "iac.dockerfile.healthcheck-missing",
                {f.rule_id for f in run_scan(root / "Dockerfile.good", selected_engines=["iac"]).findings},
            )


if __name__ == "__main__":
    unittest.main()
