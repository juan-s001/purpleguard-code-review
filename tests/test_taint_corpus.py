"""Phase 1.5: Labeled corpus precision/recall verification for bounded inter-procedural taint."""

from __future__ import annotations

import ast
import unittest

from purpleguard.engines.taint import analyze_interprocedural_taint

# Maps expected rule_id -> (positive_samples, negative_samples)
TAINT_CORPUS: dict[str, tuple[list[str], list[str]]] = {
    "sast.taint.cwe-089.sql-injection": (
        [
            (
                "def run_query(cursor, sql):\n"
                "    return cursor.execute(sql)\n"
                "def build_query(email):\n"
                "    return f'SELECT * FROM users WHERE email = {email}'\n"
                "def handler(request, cursor):\n"
                "    email = request.args.get('email')\n"
                "    q = build_query(email)\n"
                "    return run_query(cursor, q)\n"
            ),
        ],
        [
            (
                "def run_query(cursor, uid):\n"
                "    return cursor.execute('SELECT * FROM users WHERE id = %s', (uid,))\n"
                "def handler(request, cursor):\n"
                "    uid = int(request.args.get('id'))\n"
                "    return run_query(cursor, uid)\n"
            ),
        ],
    ),
    "sast.taint.cwe-078.command-injection": (
        [
            (
                "import os\n"
                "def run_cmd(cmd):\n"
                "    os.system(cmd)\n"
                "def ping_host(host):\n"
                "    run_cmd('ping -c 1 ' + host)\n"
                "def endpoint(request):\n"
                "    host = request.form['host']\n"
                "    ping_host(host)\n"
            ),
        ],
        [
            (
                "import os, shlex\n"
                "def run_cmd(cmd):\n"
                "    os.system(cmd)\n"
                "def endpoint(request):\n"
                "    host = shlex.quote(request.form['host'])\n"
                "    run_cmd(host)\n"
            ),
        ],
    ),
    "sast.taint.cwe-022.path-traversal": (
        [
            (
                "import os\n"
                "def load_file(full_path):\n"
                "    return open(full_path, 'r')\n"
                "def download(request):\n"
                "    name = request.args['file']\n"
                "    return load_file(os.path.join('/uploads', name))\n"
            ),
        ],
        [
            (
                "import os\n"
                "def load_file(full_path):\n"
                "    return open(full_path, 'r')\n"
                "def download(request):\n"
                "    name = os.path.basename(request.args['file'])\n"
                "    return load_file(os.path.join('/uploads', name))\n"
            ),
        ],
    ),
    "sast.taint.cwe-918.ssrf": (
        [
            (
                "import requests\n"
                "def fetch_remote(url):\n"
                "    return requests.get(url)\n"
                "def webhook(request):\n"
                "    target = request.json['callback']\n"
                "    return fetch_remote(target)\n"
            ),
        ],
        [
            (
                "import requests\n"
                "def fetch_remote(url):\n"
                "    return requests.get(url)\n"
                "def webhook():\n"
                "    return fetch_remote('https://api.example.com/hook')\n"
            ),
        ],
    ),
    "sast.taint.cwe-079.xss": (
        [
            (
                "from django.utils.safestring import mark_safe\n"
                "def render_badge(text):\n"
                "    return mark_safe(text)\n"
                "def profile(request):\n"
                "    bio = request.GET['bio']\n"
                "    return render_badge(bio)\n"
            ),
        ],
        [
            (
                "import html\n"
                "from django.utils.safestring import mark_safe\n"
                "def render_badge(text):\n"
                "    return mark_safe(text)\n"
                "def profile(request):\n"
                "    bio = html.escape(request.GET['bio'])\n"
                "    return render_badge(bio)\n"
            ),
        ],
    ),
}


class TestInterProceduralTaintCorpus(unittest.TestCase):
    def _run_taint(self, code: str, max_call_depth: int = 4) -> list[str]:
        tree = ast.parse(code, filename="app.py")
        findings = analyze_interprocedural_taint(
            [("app.py", tree, code.splitlines())],
            max_call_depth=max_call_depth,
        )
        return [f.rule_id for f in findings]

    def test_taint_corpus_has_perfect_precision_and_recall(self) -> None:
        for rule_id, (positives, negatives) in TAINT_CORPUS.items():
            tp = fn = fp = 0
            for code in positives:
                if rule_id in self._run_taint(code):
                    tp += 1
                else:
                    fn += 1
            for code in negatives:
                if rule_id in self._run_taint(code):
                    fp += 1
            precision = tp / (tp + fp) if (tp + fp) else 0.0
            recall = tp / (tp + fn) if (tp + fn) else 0.0
            with self.subTest(rule_id=rule_id):
                self.assertEqual(precision, 1.0)
                self.assertEqual(recall, 1.0)

    def test_call_depth_bound_is_enforced(self) -> None:
        deep_chain = (
            "import os\n"
            "def f3(x):\n    os.system(x)\n"
            "def f2(x):\n    f3(x)\n"
            "def f1(x):\n    f2(x)\n"
            "def entry(request):\n    f1(request.args['cmd'])\n"
        )
        # Depth 3 flow: caught at max_call_depth=4, skipped at max_call_depth=1
        self.assertIn("sast.taint.cwe-078.command-injection", self._run_taint(deep_chain, max_call_depth=4))
        self.assertEqual(self._run_taint(deep_chain, max_call_depth=1), [])


if __name__ == "__main__":
    unittest.main()
