"""Metamorphic invariance harness for PurpleGuard's C/C++ AST engine.

Verifies that semantics-preserving transformations (variable renaming, comment/whitespace
injection, dead-branch `if (0)` wrapping, live-branch `if (1)` wrapping, and safe-guard
wrapping) do NOT cause false negatives on vulnerable snippets or false positives on safe ones.
"""

from __future__ import annotations

from pathlib import Path
import re
import tempfile
import unittest

from purpleguard.engines.registry import run_scan

# (name, expected_cwe, bad_code, safe_code, rename_pair)
_CASES: tuple[tuple[str, str, str, str, tuple[str, str]], ...] = (
    (
        "cwe416_uaf",
        "CWE-416",
        "#include <stdlib.h>\n"
        "int f(void) {\n"
        "    char *ptr = (char *)malloc(32);\n"
        "    free(ptr);\n"
        "    return ptr[0];\n"
        "}\n",
        "#include <stdlib.h>\n"
        "int f(void) {\n"
        "    char *ptr = (char *)malloc(32);\n"
        "    free(ptr);\n"
        "    ptr = NULL;\n"
        "    return 0;\n"
        "}\n",
        ("ptr", "block_ref"),
    ),
    (
        "cwe415_double_free",
        "CWE-415",
        "#include <stdlib.h>\n"
        "void f(void) {\n"
        "    char *mem = (char *)malloc(16);\n"
        "    free(mem);\n"
        "    free(mem);\n"
        "}\n",
        "#include <stdlib.h>\n"
        "void f(void) {\n"
        "    char *mem = (char *)malloc(16);\n"
        "    free(mem);\n"
        "    mem = NULL;\n"
        "    free(mem);\n"
        "}\n",
        ("mem", "alloc_ptr"),
    ),
    (
        "cwe121_oob_stack",
        "CWE-121",
        "void f(void) {\n"
        "    int idx = 10;\n"
        "    int arr[10] = {0};\n"
        "    if (idx >= 0) {\n"
        "        arr[idx] = 1;\n"
        "    }\n"
        "}\n",
        "void f(void) {\n"
        "    int idx = 10;\n"
        "    int arr[10] = {0};\n"
        "    if (idx >= 0 && idx < 10) {\n"
        "        arr[idx] = 1;\n"
        "    }\n"
        "}\n",
        ("idx", "slot_pos"),
    ),
    (
        "cwe122_struct_overrun",
        "CWE-122",
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "struct Rec { char buf[16]; void *next; };\n"
        "void f(const char *src) {\n"
        "    struct Rec *rec = (struct Rec *)malloc(sizeof(struct Rec));\n"
        "    memcpy(rec->buf, src, sizeof(*rec));\n"
        "    free(rec);\n"
        "}\n",
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "struct Rec { char buf[16]; void *next; };\n"
        "void f(const char *src) {\n"
        "    struct Rec *rec = (struct Rec *)malloc(sizeof(struct Rec));\n"
        "    memcpy(rec->buf, src, sizeof(rec->buf));\n"
        "    free(rec);\n"
        "}\n",
        ("rec", "node_ptr"),
    ),
    (
        "cwe190_max_add",
        "CWE-190",
        "#include <limits.h>\n"
        "int f(void) {\n"
        "    char val = CHAR_MAX;\n"
        "    char out = val + 1;\n"
        "    return out;\n"
        "}\n",
        "#include <limits.h>\n"
        "int f(void) {\n"
        "    char val = CHAR_MAX;\n"
        "    if (val < CHAR_MAX) {\n"
        "        char out = val + 1;\n"
        "        return out;\n"
        "    }\n"
        "    return 0;\n"
        "}\n",
        ("val", "counter_v"),
    ),
    (
        "cwe134_format_string",
        "CWE-134",
        "#include <stdio.h>\n"
        "void f(const char *msg) {\n"
        "    printf(msg);\n"
        "}\n",
        "#include <stdio.h>\n"
        "void f(const char *msg) {\n"
        '    printf("%s", msg);\n'
        "}\n",
        ("msg", "user_banner"),
    ),
)


def _rename_var(code: str, old: str, new: str) -> str:
    return re.sub(rf"\b{re.escape(old)}\b", new, code)


def _inject_comments_and_spacing(code: str) -> str:
    out: list[str] = []
    for line in code.splitlines():
        if line.strip().startswith("#"):
            out.append(line)
        else:
            out.append(f"  {line}  /* metamorphic pad */")
    return "\n".join(out) + "\n"


def _wrap_in_live_branch(code: str) -> str:
    m = re.search(r"(\{\n)([\s\S]*?)(\n\})", code)
    if not m:
        return code
    inner = "\n".join("    " + ln for ln in m.group(2).splitlines())
    return code[: m.start(2)] + "    if (1) {\n" + inner + "\n    }" + code[m.end(2) :]


def _wrap_in_dead_branch_safe(code: str) -> str:
    """Take a vulnerable body and put it inside `if (0) { ... }` — must NOT fire."""
    m = re.search(r"(\{\n)([\s\S]*?)(\n\})", code)
    if not m:
        return code
    inner = "\n".join("    " + ln for ln in m.group(2).splitlines())
    return code[: m.start(2)] + "    if (0) {\n" + inner + "\n    }" + code[m.end(2) :]


class TestMetamorphicCppAst(unittest.TestCase):
    def _scan_cwes(self, code: str, filename: str = "meta.c") -> set[str]:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / filename
            p.write_text(code, encoding="utf-8")
            rep = run_scan(p, selected_engines=["sast"])
            cwes: set[str] = set()
            for f in rep.findings:
                cwes.update(f.cwe)
            return cwes

    def test_metamorphic_invariance_across_six_cwes(self) -> None:
        for name, expected_cwe, bad, safe, (old_var, new_var) in _CASES:
            with self.subTest(case=name):
                # Baseline bad & safe
                self.assertIn(expected_cwe, self._scan_cwes(bad), f"{name} baseline bad missed")
                self.assertNotIn(expected_cwe, self._scan_cwes(safe), f"{name} baseline safe FP")

                # Transform 1: variable renaming preserves verdict
                self.assertIn(expected_cwe, self._scan_cwes(_rename_var(bad, old_var, new_var)))
                self.assertNotIn(expected_cwe, self._scan_cwes(_rename_var(safe, old_var, new_var)))

                # Transform 2: comments & whitespace padding preserves verdict
                self.assertIn(expected_cwe, self._scan_cwes(_inject_comments_and_spacing(bad)))
                self.assertNotIn(expected_cwe, self._scan_cwes(_inject_comments_and_spacing(safe)))

                # Transform 3: wrapping bad code in `if (1)` keeps detection
                self.assertIn(expected_cwe, self._scan_cwes(_wrap_in_live_branch(bad)))

                # Transform 4: dead-branch `if (0)` suppression on lifetime/oob/overflow rules
                if expected_cwe in ("CWE-416", "CWE-415", "CWE-121", "CWE-190"):
                    self.assertNotIn(
                        expected_cwe,
                        self._scan_cwes(_wrap_in_dead_branch_safe(bad)),
                        f"{name} fired inside dead if (0) branch",
                    )


if __name__ == "__main__":
    unittest.main()
