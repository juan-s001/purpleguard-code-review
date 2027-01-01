"""Zero-dependency seeded fuzz smoke tests for hand-rolled C/C++ and YAML parsers."""

from __future__ import annotations

from pathlib import Path
import random
import tempfile
import unittest

from purpleguard.engines.cpp_ast import extract_functions, scan_cpp_ast_file, tokenize_cpp
from purpleguard.engines.iac import IaCEngine

_C_TOKENS = [
    "void", "int", "char", "struct", "if", "else", "for", "while", "switch", "case",
    "return", "goto", "free", "malloc", "calloc", "realloc", "new", "delete", "sizeof",
    "printf", "snprintf", "scanf", "strcpy", "memcpy", "fgets", "recv", "atoi",
    "(", ")", "{", "}", "[", "]", ";", ",", ":", "=", "==", "!=", "<=", "->", "*", "&",
    "++", "--", "+", "-", "?", "foo", "data", "buf", "len", "0", "1", "100",
    '"hello %s"', '"unterminated', "/* comment", "// line\n", "#define X 10\n",
    "#ifndef OMITBAD\n", "#endif\n", "\n", " ", "\t",
]

_YAML_TOKENS = [
    "apiVersion: apps/v1", "kind: Deployment", "kind: ClusterRoleBinding",
    "AWSTemplateFormatVersion: '2010-09-09'", "Type: AWS::S3::Bucket",
    "---", "  ", "    ", "      ", "- ", "privileged: true", "runAsUser: 0",
    "hostPath:", "  path: /var/run/docker.sock", "image: nginx:latest",
    "CidrIp: 0.0.0.0/0", "AccessControl: PublicRead", "Encrypted: false",
    "Action: '*'", "name: cluster-admin", "add: [SYS_ADMIN]", "{a: [b, c",
    "# comment", 'quoted: "unterminated', "\n", ":", "[", "]", "{", "}",
]


class TestParserFuzzSmoke(unittest.TestCase):
    def test_cpp_tokenizer_parser_and_scanner_do_not_crash(self) -> None:
        rng = random.Random(20270101)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for i in range(60):
                length = rng.randint(1, 80)
                snippet = " ".join(rng.choice(_C_TOKENS) for _ in range(length))
                tokens = tokenize_cpp(snippet)
                _ = extract_functions(tokens)
                c_file = root / f"fuzz_{i}.c"
                c_file.write_text(snippet, encoding="utf-8")
                findings, err = scan_cpp_ast_file(c_file, f"fuzz_{i}.c")
                self.assertIsNone(err)
                self.assertIsInstance(findings, list)

    def test_iac_yaml_scanner_does_not_crash(self) -> None:
        rng = random.Random(20270102)
        engine = IaCEngine()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for i in range(60):
                length = rng.randint(1, 50)
                doc = "\n".join(rng.choice(_YAML_TOKENS) for _ in range(length))
                yml_file = root / f"fuzz_{i}.yaml"
                yml_file.write_text(doc, encoding="utf-8")
                errors: list[str] = []
                findings = engine._scan_yaml(yml_file, f"fuzz_{i}.yaml", errors)
                self.assertEqual(errors, [])
                self.assertIsInstance(findings, list)


if __name__ == "__main__":
    unittest.main()
