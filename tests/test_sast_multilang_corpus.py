"""Labeled corpus precision/recall verification for JS/TS, Go, Java, and C/C++ SAST rules."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from purpleguard.engines.sast import SASTEngine
from purpleguard.models import ScanContext

# Maps rule_id -> (filename, positive_samples, negative_samples)
MULTILANG_CORPUS: dict[str, tuple[str, list[str], list[str]]] = {
    # --- JavaScript / TypeScript (8 rules) ---
    "sast.js.cwe-089.sql-injection": (
        "app.ts",
        [
            "db.query(`SELECT * FROM users WHERE email = '${email}'`);\n",
            'db.execute("DELETE FROM orders WHERE id = " + orderId);\n',
        ],
        [
            "db.query('SELECT * FROM users WHERE email = $1', [email]);\n",
            "// db.query(`SELECT * FROM users WHERE id = ${id}`);\n",
        ],
    ),
    "sast.js.cwe-078.command-injection": (
        "run.js",
        [
            "exec(`ping -c 1 ${host}`);\n",
            "execSync(userCmd);\n",
        ],
        [
            "execFile('ping', ['-c', '1', host]);\n",
            "regex.exec(userInput);\n",
        ],
    ),
    "sast.js.cwe-079.xss": (
        "view.tsx",
        [
            "el.innerHTML = userBio;\n",
            "return <div dangerouslySetInnerHTML={{ __html: comment }} />;\n",
        ],
        [
            "el.textContent = userBio;\n",
            'el.innerHTML = "<b>Static</b>";\n',
        ],
    ),
    "sast.js.cwe-094.code-injection": (
        "calc.js",
        [
            "const result = eval(expr);\n",
            "const fn = new Function(body);\n",
        ],
        [
            "const data = JSON.parse(raw);\n",
            'const x = eval("1 + 1");\n',
        ],
    ),
    "sast.js.cwe-022.path-traversal": (
        "files.js",
        [
            "fs.readFileSync(path.join('/uploads', req.params.file));\n",
            "fs.readFile(`/var/data/${name}`, cb);\n",
        ],
        [
            "const safe = path.basename(req.params.file);\nfs.readFileSync(path.join('/uploads', safe));\n",
            "fs.readFileSync('/etc/hosts');\n",
        ],
    ),
    "sast.js.cwe-295.improper-cert-validation": (
        "tls.ts",
        [
            "const agent = new https.Agent({ rejectUnauthorized: false });\n",
            "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';\n",
        ],
        [
            "const agent = new https.Agent({ rejectUnauthorized: true });\n",
        ],
    ),
    "sast.js.cwe-327.weak-crypto": (
        "hash.js",
        [
            "crypto.createHash('md5').update(pw).digest('hex');\n",
            'crypto.createHash("sha1").update(data).digest("hex");\n',
        ],
        [
            "crypto.createHash('sha256').update(data).digest('hex');\n",
        ],
    ),
    "sast.js.cwe-918.ssrf": (
        "proxy.ts",
        [
            "const res = await fetch(userUrl);\n",
            "const res = await axios.get(`https://${host}/api`);\n",
        ],
        [
            "const res = await fetch('https://api.example.com/health');\n",
            "const res = await axios.get('https://status.example.com');\n",
        ],
    ),
    # --- Go (7 rules) ---
    "sast.go.cwe-089.sql-injection": (
        "repo.go",
        [
            'db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = %s", id))\n',
            'db.Exec("DELETE FROM sessions WHERE token = " + tok)\n',
        ],
        [
            'db.Query("SELECT * FROM users WHERE id = $1", id)\n',
        ],
    ),
    "sast.go.cwe-078.command-injection": (
        "cmd.go",
        [
            'exec.Command("sh", "-c", userCmd)\n',
            'exec.CommandContext(ctx, "/bin/bash", "-c", "ls " + dir)\n',
        ],
        [
            'exec.Command("ls", "-la", dir)\n',
            'exec.Command("sh", "-c", "echo ok")\n',
        ],
    ),
    "sast.go.cwe-079.xss": (
        "render.go",
        [
            "out := template.HTML(userInput)\n",
            "js := template.JS(payload)\n",
        ],
        [
            'out := template.HTML("<b>Static</b>")\n',
        ],
    ),
    "sast.go.cwe-022.path-traversal": (
        "files.go",
        [
            'os.ReadFile(filepath.Join("/data", name))\n',
            'os.Open(filepath.Join(baseDir, reqPath))\n',
        ],
        [
            'safe := filepath.Base(name)\nos.ReadFile(filepath.Join("/data", safe))\n',
            'os.ReadFile("/data/config.json")\n',
        ],
    ),
    "sast.go.cwe-295.improper-cert-validation": (
        "client.go",
        [
            "cfg := &tls.Config{InsecureSkipVerify: true}\n",
        ],
        [
            "cfg := &tls.Config{InsecureSkipVerify: false}\n",
        ],
    ),
    "sast.go.cwe-327.weak-crypto": (
        "crypto.go",
        [
            "h := md5.New()\n",
            "sum := sha1.Sum(data)\n",
        ],
        [
            "h := sha256.New()\n",
        ],
    ),
    "sast.go.cwe-918.ssrf": (
        "fetch.go",
        [
            "resp, err := http.Get(targetURL)\n",
            "resp, err := http.Post(webhookURL, contentType, body)\n",
        ],
        [
            'resp, err := http.Get("https://api.example.com/status")\n',
        ],
    ),
    # --- Java (6 rules) ---
    "sast.java.cwe-089.sql-injection": (
        "UserRepo.java",
        [
            'stmt.executeQuery("SELECT * FROM users WHERE name = " + username);\n',
            'stmt.executeUpdate("DELETE FROM items WHERE id = " + id);\n',
        ],
        [
            'PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE name = ?");\n',
        ],
    ),
    "sast.java.cwe-078.command-injection": (
        "Runner.java",
        [
            'Runtime.getRuntime().exec("ping -c 1 " + host);\n',
            "Runtime.getRuntime().exec(cmd);\n",
        ],
        [
            'Runtime.getRuntime().exec("ls -la");\n',
        ],
    ),
    "sast.java.cwe-502.insecure-deserialization": (
        "Loader.java",
        [
            "Object obj = ois.readObject();\n",
        ],
        [
            "ois.setObjectInputFilter(filter);\nObject obj = ois.readObject();\n",
        ],
    ),
    "sast.java.cwe-611.xxe": (
        "XmlUtil.java",
        [
            "DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\n",
        ],
        [
            'DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\ndbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);\n',
        ],
    ),
    "sast.java.cwe-327.weak-crypto": (
        "Crypto.java",
        [
            'MessageDigest md = MessageDigest.getInstance("MD5");\n',
            'Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");\n',
        ],
        [
            'MessageDigest md = MessageDigest.getInstance("SHA-256");\n',
            'Cipher c = Cipher.getInstance("AES/GCM/NoPadding");\n',
        ],
    ),
    "sast.java.cwe-330.weak-randomness": (
        "TokenGen.java",
        [
            "Random tokenRng = new Random();\n",
        ],
        [
            "SecureRandom tokenRng = new SecureRandom();\n",
            "Random diceRng = new Random();\n",
        ],
    ),
    # --- C / C++ (4 rules) ---
    "sast.c.cwe-120.buffer-overflow": (
        "buf.c",
        [
            "strcpy(dest, src);\n",
            "sprintf(buf, \"%s\", input);\n",
        ],
        [
            "snprintf(buf, sizeof(buf), \"%s\", input);\n",
            "fgets(buf, sizeof(buf), stdin);\n",
        ],
    ),
    "sast.c.cwe-134.format-string": (
        "log.c",
        [
            "printf(user_msg);\n",
            "fprintf(stderr, err_buf);\n",
        ],
        [
            'printf("%s\\n", user_msg);\n',
            'fprintf(stderr, "%s", err_buf);\n',
        ],
    ),
    "sast.c.cwe-078.command-injection": (
        "exec.cpp",
        [
            "system(cmd_buf);\n",
            'popen(user_cmd, "r");\n',
        ],
        [
            'system("ls -la");\n',
        ],
    ),
    "sast.c.cwe-330.weak-randomness": (
        "auth.c",
        [
            "int session_token = rand();\n",
        ],
        [
            "int roll = rand();\n",
        ],
    ),
}


class TestMultiLangSASTCorpus(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = SASTEngine()

    def _scan_code(self, filename: str, code: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / filename
            path.write_text(code, encoding="utf-8")
            res = self.engine.run(ScanContext(target=Path(tmp), files=[path]))
            self.assertEqual(res.errors, [])
            return [f.rule_id for f in res.findings]

    def test_all_multilang_rules_have_perfect_precision_and_recall(self) -> None:
        self.assertEqual(len(MULTILANG_CORPUS), 25)
        for rule_id, (filename, positives, negatives) in MULTILANG_CORPUS.items():
            tp = 0
            fn = 0
            fp = 0
            for code in positives:
                hit_rules = self._scan_code(filename, code)
                if rule_id in hit_rules:
                    tp += 1
                else:
                    fn += 1
            for code in negatives:
                hit_rules = self._scan_code(filename, code)
                if rule_id in hit_rules:
                    fp += 1

            precision = tp / (tp + fp) if (tp + fp) else 0.0
            recall = tp / (tp + fn) if (tp + fn) else 0.0
            with self.subTest(rule_id=rule_id):
                self.assertEqual(precision, 1.0, f"{rule_id} precision={precision} (tp={tp}, fp={fp})")
                self.assertEqual(recall, 1.0, f"{rule_id} recall={recall} (tp={tp}, fn={fn})")


if __name__ == "__main__":
    unittest.main()
