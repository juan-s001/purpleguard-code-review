"""Labeled corpus precision/recall verification for all 12 SAST CWE rules."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from purpleguard.engines.sast import SASTEngine
from purpleguard.models import ScanContext

# Each entry maps rule_id -> (positive_samples, negative_samples)
SAST_CORPUS: dict[str, tuple[list[str], list[str]]] = {
    "sast.cwe-089.sql-injection": (
        [
            "def f(cursor, email):\n    cursor.execute(f'SELECT * FROM users WHERE email = {email}')\n",
            "def f(cursor, uid):\n    q = 'DELETE FROM accounts WHERE id = ' + uid\n    cursor.execute(q)\n",
        ],
        [
            "def f(cursor, email):\n    cursor.execute('SELECT * FROM users WHERE email = %s', (email,))\n",
            "def f(cursor):\n    cursor.execute('SELECT COUNT(*) FROM users')\n",
        ],
    ),
    "sast.cwe-078.command-injection": (
        [
            "import os\ndef f(host):\n    os.system('ping -c 1 ' + host)\n",
            "import subprocess\ndef f(cmd):\n    subprocess.run(cmd, shell=True)\n",
        ],
        [
            "import subprocess\ndef f(host):\n    subprocess.run(['ping', '-c', '1', host], shell=False)\n",
            "import os\ndef f():\n    os.system('echo ok')\n",
        ],
    ),
    "sast.cwe-079.xss": (
        [
            "from django.utils.safestring import mark_safe\ndef f(name):\n    return mark_safe(f'<b>{name}</b>')\n",
            "from flask import render_template_string\ndef f(bio):\n    return render_template_string(bio)\n",
        ],
        [
            "from django.utils.safestring import mark_safe\ndef f():\n    return mark_safe('<b>Static</b>')\n",
            "def f(name):\n    return f'Hello {name}'\n",
        ],
    ),
    "sast.cwe-022.path-traversal": (
        [
            "import os\ndef f(filename):\n    p = os.path.join('/var/data', filename)\n    return open(p, 'r')\n",
            "def f(name):\n    return open(f'/uploads/{name}', 'rb')\n",
        ],
        [
            "import os\ndef f(filename):\n    safe = os.path.basename(filename)\n    p = os.path.join('/var/data', safe)\n    return open(p, 'r')\n",
            "def f():\n    return open('/var/data/readme.txt', 'r')\n",
        ],
    ),
    "sast.cwe-094.code-injection": (
        [
            "def f(expr):\n    return eval(expr)\n",
            "def f(code):\n    exec(code)\n",
        ],
        [
            "import ast\ndef f(expr):\n    return ast.literal_eval(expr)\n",
            "def f():\n    return eval('1 + 1')\n",
        ],
    ),
    "sast.cwe-502.insecure-deserialization": (
        [
            "import pickle\ndef f(blob):\n    return pickle.loads(blob)\n",
            "import yaml\ndef f(raw):\n    return yaml.load(raw)\n",
        ],
        [
            "import json\ndef f(raw):\n    return json.loads(raw)\n",
            "import yaml\ndef f(raw):\n    return yaml.load(raw, Loader=yaml.SafeLoader)\n",
        ],
    ),
    "sast.cwe-327.weak-crypto": (
        [
            "import hashlib\ndef f(data):\n    return hashlib.md5(data).hexdigest()\n",
            "import hashlib\ndef f(data):\n    return hashlib.sha1(data).hexdigest()\n",
        ],
        [
            "import hashlib\ndef f(data):\n    return hashlib.sha256(data).hexdigest()\n",
            "import hashlib\ndef f(data):\n    return hashlib.md5(data, usedforsecurity=False).hexdigest()\n",
        ],
    ),
    "sast.cwe-330.weak-randomness": (
        [
            "import random\ndef make_token():\n    token = random.randint(1000, 9999)\n    return token\n",
            "import random\ndef f():\n    session_key = random.choice(['a', 'b', 'c'])\n    return session_key\n",
        ],
        [
            "import secrets\ndef make_token():\n    return secrets.token_urlsafe(32)\n",
            "import random\ndef roll_dice():\n    side = random.randint(1, 6)\n    return side\n",
        ],
    ),
    "sast.cwe-295.improper-cert-validation": (
        [
            "import requests\ndef f():\n    return requests.get('https://api.example.com', verify=False)\n",
            "import ssl\ndef f():\n    return ssl._create_unverified_context()\n",
        ],
        [
            "import requests\ndef f():\n    return requests.get('https://api.example.com', verify=True)\n",
            "import ssl\ndef f():\n    return ssl.create_default_context()\n",
        ],
    ),
    "sast.cwe-611.xxe": (
        [
            "import xml.etree.ElementTree as ET\ndef f(data):\n    return ET.fromstring(data)\n",
            "from lxml import etree\ndef f():\n    return etree.XMLParser(resolve_entities=True)\n",
        ],
        [
            "from lxml import etree\ndef f():\n    return etree.XMLParser(resolve_entities=False)\n",
            "import defusedxml.ElementTree as ET\ndef f(data):\n    return ET.fromstring(data)\n",
        ],
    ),
    "sast.cwe-918.ssrf": (
        [
            "import requests\ndef f(user_url):\n    return requests.get(user_url)\n",
            "import urllib.request\ndef f(host):\n    return urllib.request.urlopen(f'https://{host}/health')\n",
        ],
        [
            "import requests\ndef f():\n    return requests.get('https://status.example.com/health')\n",
            "import requests\nENDPOINT = 'https://api.example.com/v1'\ndef f():\n    return requests.get(ENDPOINT)\n",
        ],
    ),
    "sast.cwe-489.debug-enabled": (
        [
            "DEBUG = True\n",
            "def main(app):\n    app.run(host='0.0.0.0', debug=True)\n",
        ],
        [
            "DEBUG = False\n",
            "def main(app):\n    app.run(host='127.0.0.1', debug=False)\n",
        ],
    ),
}


class TestSASTCorpus(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = SASTEngine()

    def _scan_code(self, code: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.py"
            path.write_text(code, encoding="utf-8")
            res = self.engine.run(ScanContext(target=Path(tmp), files=[path]))
            self.assertEqual(res.errors, [])
            return [f.rule_id for f in res.findings]

    def test_all_12_cwe_rules_have_perfect_precision_and_recall(self) -> None:
        self.assertEqual(len(SAST_CORPUS), 12)
        for rule_id, (positives, negatives) in SAST_CORPUS.items():
            tp = 0
            fn = 0
            fp = 0
            for code in positives:
                hit_rules = self._scan_code(code)
                if rule_id in hit_rules:
                    tp += 1
                else:
                    fn += 1
            for code in negatives:
                hit_rules = self._scan_code(code)
                if rule_id in hit_rules:
                    fp += 1

            precision = tp / (tp + fp) if (tp + fp) else 0.0
            recall = tp / (tp + fn) if (tp + fn) else 0.0
            with self.subTest(rule_id=rule_id):
                self.assertEqual(precision, 1.0, f"{rule_id} precision={precision} (tp={tp}, fp={fp})")
                self.assertEqual(recall, 1.0, f"{rule_id} recall={recall} (tp={tp}, fn={fn})")


if __name__ == "__main__":
    unittest.main()
