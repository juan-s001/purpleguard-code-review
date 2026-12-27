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

    def test_cpp_oob_index_struct_overrun_and_int_overflow_with_safe_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bad.c").write_text(
                "#include <limits.h>\n"
                "#include <stdlib.h>\n"
                "#include <string.h>\n"
                "struct S { char first[16]; void *second; };\n"
                "void oob_stack(void) {\n"
                "    int idx = 10;\n"
                "    int buf[10] = {0};\n"
                "    if (idx >= 0) { buf[idx] = 1; }\n"
                "}\n"
                "void struct_overrun(const char *src) {\n"
                "    struct S *s = (struct S *)malloc(sizeof(struct S));\n"
                "    memcpy(s->first, src, sizeof(*s));\n"
                "    free(s);\n"
                "}\n"
                "int int_wrap(void) {\n"
                "    char data = CHAR_MAX;\n"
                "    char res = data + 1;\n"
                "    return res;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "good.c").write_text(
                "#include <limits.h>\n"
                "#include <stdlib.h>\n"
                "#include <string.h>\n"
                "struct S { char first[16]; void *second; };\n"
                "void oob_stack_safe(void) {\n"
                "    int idx = 10;\n"
                "    int buf[10] = {0};\n"
                "    if (idx >= 0 && idx < (10)) { buf[idx] = 1; }\n"
                "}\n"
                "void struct_safe(const char *src) {\n"
                "    struct S *s = (struct S *)malloc(sizeof(struct S));\n"
                "    memcpy(s->first, src, sizeof(s->first));\n"
                "    free(s);\n"
                "}\n"
                "int int_wrap_safe(void) {\n"
                "    char data = CHAR_MAX;\n"
                "    if (data < CHAR_MAX) { char res = data + 1; return res; }\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            bad_rep = run_scan(root / "bad.c", selected_engines=["sast"])
            bad_rules = {f.rule_id for f in bad_rep.findings}
            self.assertIn("sast.cpp.cwe-121.oob-array-index", bad_rules)
            self.assertIn("sast.cpp.cwe-122.struct-field-overrun", bad_rules)
            self.assertIn("sast.cpp.cwe-190.integer-overflow", bad_rules)

            good_rep = run_scan(root / "good.c", selected_engines=["sast"])
            good_rules = {f.rule_id for f in good_rep.findings}
            self.assertNotIn("sast.cpp.cwe-121.oob-array-index", good_rules)
            self.assertNotIn("sast.cpp.cwe-122.struct-field-overrun", good_rules)
            self.assertNotIn("sast.cpp.cwe-190.integer-overflow", good_rules)

    def test_cjson_real_world_fp_fixes_and_python_taint_codeflows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "real_safe.c").write_text(
                "#include <limits.h>\n"
                "#include <stdio.h>\n"
                "#include <string.h>\n"
                '#define TEST_DIR_PATH "inputs/"\n'
                "typedef unsigned char *(*alloc_fn)(unsigned char *, size_t);\n"
                "void helpers(char *out, const char *name, alloc_fn realloc_cb, unsigned char *buf) {\n"
                "    size_t newsize = INT_MAX;\n"
                "    unsigned char *next = (unsigned char*)realloc_cb(buf, newsize);\n"
                "    (void)next;\n"
                '    sprintf(out, TEST_DIR_PATH"%s", name);\n'
                '    strcpy(out, "null");\n'
                '    sprintf(out, "true");\n'
                "}\n",
                encoding="utf-8",
            )
            c_rep = run_scan(root / "real_safe.c", selected_engines=["sast"])
            c_rules = {f.rule_id for f in c_rep.findings}
            self.assertNotIn("sast.cpp.cwe-134.format-string", c_rules)
            self.assertNotIn("sast.cpp.cwe-190.integer-overflow", c_rules)
            # Constant-literal strcpy(out, "null") and sprintf(out, "true") must not trigger cwe-242
            cwe242_lines = {
                f.location.start_line
                for f in c_rep.findings
                if f.rule_id == "sast.cpp.cwe-242.unsafe-api"
            }
            self.assertNotIn(11, cwe242_lines)
            self.assertNotIn(12, cwe242_lines)

            (root / "taint_py.py").write_text(
                "import os\n"
                "def run_cmd(cmd):\n"
                "    os.system(cmd)\n"
                "def wrapper(c):\n"
                "    run_cmd(c)\n"
                "def handler(request):\n"
                "    user_cmd = request.args.get('cmd')\n"
                "    wrapper(user_cmd)\n",
                encoding="utf-8",
            )
            py_rep = run_scan(root / "taint_py.py", selected_engines=["sast"])
            sarif = json.loads(format_sarif(py_rep))
            taint_results = [r for r in sarif["runs"][0]["results"] if ".taint." in r["ruleId"]]
            self.assertGreaterEqual(len(taint_results), 1)
            self.assertIn("codeFlows", taint_results[0])
            locs = taint_results[0]["codeFlows"][0]["threadFlows"][0]["locations"]
            self.assertGreaterEqual(len(locs), 2)


if __name__ == "__main__":
    unittest.main()
