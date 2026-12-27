"""Synthetic canary token + hard-negative precision suite for SecretsEngine."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from purpleguard.engines.registry import run_scan


class TestSecretsCanaryAndHardNegatives(unittest.TestCase):
    def test_new_provider_canaries_detected_and_redacted(self) -> None:
        # Constructed dynamically so this test file itself never trips repo secret scans.
        sts_key = "ASIA" + "9KLM2PQR4TVWX7YZ"
        fg_pat = "github_pat_" + "11A2B3C4D5E6F7G8H9I0J1K2L3M4N5O6P"
        stripe_rk = "rk_live_" + "51N2mP3qR4tV5wX6yZ7aB8cD9eF"
        slack_wh = "https://hooks.slack.com/services/" + "T9K2M4P6Q/B8R3T5V7W/x9Y2zA4bC6dE8fG1hJ3k"

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "secrets.env").write_text(
                f"AWS_ACCESS_KEY_ID={sts_key}\n"
                f"GH_TOKEN={fg_pat}\n"
                f"STRIPE_KEY={stripe_rk}\n"
                f"SLACK_WEBHOOK={slack_wh}\n",
                encoding="utf-8",
            )
            rep = run_scan(root, selected_engines=["secrets"])
            rules = {f.rule_id for f in rep.findings}
            self.assertIn("secrets.aws-sts-key", rules)
            self.assertIn("secrets.github-fine-grained-pat", rules)
            self.assertIn("secrets.stripe-restricted-key", rules)
            self.assertIn("secrets.slack-webhook", rules)

            serialized = json.dumps([f.to_dict() for f in rep.findings])
            for raw in (sts_key, fg_pat, stripe_rk, slack_wh):
                self.assertNotIn(raw, serialized)

    def test_hard_negatives_produce_zero_false_positives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "clean.cfg").write_text(
                "commit_sha = 818800e16ac550bcb52fbd927050f95f2e35f8af\n"
                "request_id = 550e8400-e29b-41d4-a716-446655440000\n"
                "integrity = sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC\n"
                'API_KEY = "${RUNTIME_API_KEY}"\n'
                'DB_PASSWORD = "example_placeholder_value_here"\n'
                'ACCESS_TOKEN = "<YOUR_TOKEN_HERE>"\n',
                encoding="utf-8",
            )
            rep = run_scan(root, selected_engines=["secrets"])
            self.assertEqual(rep.findings, [])


if __name__ == "__main__":
    unittest.main()
