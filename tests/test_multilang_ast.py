"""Tests for C/C++ pointer aliasing and JS/TS/Go/Java multi-line AST taint with SARIF codeFlows."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from purpleguard.engines.registry import run_scan
from purpleguard.reporters import format_sarif


class TestMultilangAstAndAliasing(unittest.TestCase):
    def test_cpp_aliased_pointer_uaf_and_double_free(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "alias_bad.c").write_text(
                "#include <stdlib.h>\n"
                "struct Node { int len; };\n"
                "int alias_uaf(void) {\n"
                "    struct Node *a = (struct Node *)malloc(sizeof(struct Node));\n"
                "    struct Node *b = a;\n"
                "    free(a);\n"
                "    return b->len;\n"
                "}\n"
                "void alias_df(void) {\n"
                "    char *x = (char *)malloc(32);\n"
                "    char *y = x;\n"
                "    free(x);\n"
                "    free(y);\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "alias_safe.c").write_text(
                "#include <stdlib.h>\n"
                "struct Node { int len; };\n"
                "int alias_reassigned_safe(void) {\n"
                "    struct Node *a = (struct Node *)malloc(sizeof(struct Node));\n"
                "    struct Node *b = a;\n"
                "    b = (struct Node *)malloc(sizeof(struct Node));\n"
                "    free(a);\n"
                "    int n = b->len;\n"
                "    free(b);\n"
                "    return n;\n"
                "}\n",
                encoding="utf-8",
            )
            bad_report = run_scan(root / "alias_bad.c", selected_engines=["sast"])
            bad_rules = {f.rule_id for f in bad_report.findings}
            self.assertIn("sast.cpp.cwe-416.use-after-free", bad_rules)
            self.assertIn("sast.cpp.cwe-415.double-free", bad_rules)

            safe_report = run_scan(root / "alias_safe.c", selected_engines=["sast"])
            safe_rules = {f.rule_id for f in safe_report.findings}
            self.assertNotIn("sast.cpp.cwe-416.use-after-free", safe_rules)
            self.assertNotIn("sast.cpp.cwe-415.double-free", safe_rules)

    def test_js_go_java_multiline_taint_with_sarif_codeflows_and_sanitizers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.js").write_text(
                "const cp = require('child_process');\n"
                "const path = require('path');\n"
                "const fs = require('fs');\n"
                "function handler(req) {\n"
                "    const dir = req.query.dir;\n"
                "    const cmd = 'ls ' + dir;\n"
                "    cp.exec(cmd);\n"
                "    const safeName = path.basename(req.query.file);\n"
                "    fs.readFileSync(safeName);\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "handler.go").write_text(
                "package main\n"
                "import (\n"
                '    "database/sql"\n'
                '    "fmt"\n'
                '    "net/http"\n'
                '    "path/filepath"\n'
                '    "os"\n'
                ")\n"
                "func h(db *sql.DB, r *http.Request) {\n"
                '    id := r.FormValue("id")\n'
                '    q := fmt.Sprintf("SELECT * FROM users WHERE id = %s", id)\n'
                "    db.Query(q)\n"
                '    clean := filepath.Base(r.FormValue("f"))\n'
                "    os.ReadFile(clean)\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "Repo.java").write_text(
                "import java.io.*;\n"
                "class Repo {\n"
                "    void load(HttpServletRequest request, String base) throws Exception {\n"
                '        String name = request.getParameter("file");\n'
                "        String full = base + name;\n"
                "        new FileInputStream(full);\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )

            report = run_scan(root, selected_engines=["sast"])
            by_file: dict[str, list] = {}
            for f in report.findings:
                by_file.setdefault(f.location.path or "", []).append(f)

            js_rules = {f.rule_id for f in by_file.get("app.js", [])}
            self.assertIn("sast.js.taint.cwe-078.command-injection", js_rules)
            self.assertNotIn("sast.js.taint.cwe-022.path-traversal", js_rules)

            go_rules = {f.rule_id for f in by_file.get("handler.go", [])}
            self.assertIn("sast.go.taint.cwe-089.sql-injection", go_rules)
            self.assertNotIn("sast.go.taint.cwe-022.path-traversal", go_rules)

            java_rules = {f.rule_id for f in by_file.get("Repo.java", [])}
            self.assertIn("sast.java.taint.cwe-022.path-traversal", java_rules)

            # Verify SARIF 2.1.0 codeFlows are populated for multi-line taint findings
            sarif = json.loads(format_sarif(report))
            results = sarif["runs"][0]["results"]
            taint_results = [r for r in results if ".taint." in r["ruleId"]]
            self.assertGreaterEqual(len(taint_results), 3)
            for tr in taint_results:
                self.assertIn("codeFlows", tr)
                locs = tr["codeFlows"][0]["threadFlows"][0]["locations"]
                self.assertGreaterEqual(len(locs), 3)


if __name__ == "__main__":
    unittest.main()
