#!/usr/bin/env python3
"""Golden suite runner for the Code Review Feature v1.

Stdlib only. No network, no API keys in mock mode.

Canonical invocation (from ~/workspace/code-review)::

    python3 golden/runner.py run --mock [--case GC-01] [--repeat 3] [--out report.json]
    python3 golden/runner.py run --model ergo [--repeat 3]   # live mode, needs keys
    python3 golden/runner.py validate

``python -m codereview golden run --mock [--case GC-01] [--repeat 3] [--out report.json]``
is the CLI form (wired in codereview/cli.py, which delegates to this
file's ``main``); this file also runs standalone as
``python3 golden/runner.py ...``.

HONESTY NOTE (read before trusting a green run): --mock mode proves the
harness and the scoring — manifests load, detectors fire, recall/severity/
precision/verdict/evidence/schema/comment-quality checks all execute and
fail when they should. It does NOT prove live-model quality: the mock
reviewer is a deterministic rule-based stand-in with canned reference
comments, not a model. Live-model quality is proven only by a live run
(``run --model <name>``) through the real CLI with real keys, and by the
cross-model matrix (3 families), which this runner marks NOT PROVEN until
such runs exist. Mock results must never be reported as model quality.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

GOLDEN_DIR = Path(__file__).resolve().parent
CASES_DIR = GOLDEN_DIR / "cases"
REPO_ROOT = GOLDEN_DIR.parent

VALID_VERDICTS = ("REQUEST_CHANGES", "APPROVE_WITH_COMMENTS", "APPROVE",
                  "NEEDS_HUMAN", "INCONCLUSIVE")
VALID_SEVERITIES = ("Blocker", "Major", "Minor", "Nit", "Question", "Praise")
VALID_LABELS = ("issue", "suggestion", "question", "nit", "praise", "thought")
VALID_DIMENSIONS = tuple(f"D{i}" for i in range(1, 15))

# --------------------------------------------------------------------------
# Minimal YAML parser (subset emitted by /tmp/gen_cases.py)
# Supports: nested block mappings, block sequences (incl. "- key: value"),
# literal block scalars (|), flow lists of scalars, double-quoted scalars
# with escapes, plain scalars (true/false/null/int/string), empty lists [].
# It is NOT a general YAML parser. Manifests must stay inside this subset;
# `validate` cross-checks by failing loudly on anything unparseable.
# --------------------------------------------------------------------------

class YamlError(ValueError):
    pass


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _next_nonblank(lines, i):
    while i < len(lines):
        if lines[i].strip():
            return i
        i += 1
    return None


def _parse_scalar(text: str):
    text = text.strip()
    if text.startswith('"') and text.endswith('"') and len(text) >= 2:
        body = text[1:-1]
        out, j = [], 0
        while j < len(body):
            c = body[j]
            if c == "\\" and j + 1 < len(body):
                nxt = body[j + 1]
                out.append({"n": "\n", "t": "\t", '"': '"', "\\": "\\"}.get(nxt, nxt))
                j += 2
            else:
                out.append(c)
                j += 1
        return "".join(out)
    if text.startswith("'") and text.endswith("'") and len(text) >= 2:
        return text[1:-1].replace("''", "'")
    if text == "true":
        return True
    if text == "false":
        return False
    if text in ("null", "~"):
        return None
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    return text


def _parse_flow(text: str):
    text = text.strip()
    if not (text.startswith("[") and text.endswith("]")):
        raise YamlError(f"bad flow list: {text!r}")
    inner = text[1:-1].strip()
    if not inner:
        return []
    items, cur, in_q, esc = [], "", False, False
    for ch in inner:
        if esc:
            cur += ch
            esc = False
        elif ch == "\\" and in_q:
            cur += ch
            esc = True
        elif ch == '"' and not in_q:
            in_q = True
            cur += ch
        elif ch == '"' and in_q:
            in_q = False
            cur += ch
        elif ch == "," and not in_q:
            items.append(_parse_scalar(cur))
            cur = ""
        else:
            cur += ch
    if cur.strip():
        items.append(_parse_scalar(cur))
    return items


def _split_kv(text: str):
    """Split 'key: value' / 'key:' into (key, value_str_or_None)."""
    m = re.match(r"^([^:#][^:]*?):\s*(.*)$", text)
    if not m:
        raise YamlError(f"expected 'key: value', got: {text!r}")
    key = m.group(1).strip()
    val = m.group(2).strip()
    return key, (val if val != "" else None)


def _parse_literal(lines, i, parent_indent):
    """Consume a literal block starting at line i. Returns (text, next_i)."""
    k = i
    collected = []
    while k < len(lines):
        ln = lines[k]
        if not ln.strip() or _indent(ln) > parent_indent:
            collected.append(ln)
            k += 1
        else:
            break
    # Drop trailing blank lines (emitter never produces them inside a block).
    while collected and not collected[-1].strip():
        collected.pop()
    if not collected:
        return "", k
    block_indent = min(_indent(ln) for ln in collected if ln.strip())
    out = []
    for ln in collected:
        out.append(ln[block_indent:] if ln.strip() else "")
    return "\n".join(out) + "\n", k


def _parse_value(lines, i, key_indent, valstr):
    """Parse the value after 'key:'. i = index of the line holding the key.
    Returns (value, next_i)."""
    if valstr is None:
        j = _next_nonblank(lines, i + 1)
        if j is None:
            return None, i + 1
        ind = _indent(lines[j])
        if ind > key_indent:
            return _parse_block(lines, j, ind)
        if ind == key_indent and lines[j].lstrip().startswith("- "):
            return _parse_seq(lines, j, ind)
        return None, i + 1
    if valstr == "|":
        return _parse_literal(lines, i + 1, key_indent)
    if valstr.startswith("["):
        return _parse_flow(valstr), i + 1
    return _parse_scalar(valstr), i + 1


def _parse_block(lines, i, indent):
    j = _next_nonblank(lines, i)
    if j is None or _indent(lines[j]) < indent:
        return None, i
    text = lines[j].lstrip()
    if text.startswith("- ") or text == "-":
        return _parse_seq(lines, j, indent)
    if ":" in text:
        return _parse_map(lines, j, indent)
    return _parse_scalar(text), j + 1


def _parse_map(lines, i, indent, first_kv=None):
    """Parse a mapping at `indent`. first_kv, when given, is
    (key, valstr, line_index) already consumed from a '- key: value' line."""
    result = {}
    pending = first_kv
    while True:
        if pending is not None:
            key, valstr, line_i = pending
            pending = None
        else:
            j = _next_nonblank(lines, i)
            if j is None:
                break
            if _indent(lines[j]) != indent or lines[j].lstrip().startswith("- "):
                break
            text = lines[j].lstrip()
            if ":" not in text:
                raise YamlError(f"expected mapping entry, got: {text!r}")
            key, valstr = _split_kv(text)
            line_i = j
        if key in result:
            raise YamlError(f"duplicate key {key!r}")
        value, i = _parse_value(lines, line_i, indent, valstr)
        result[key] = value
    return result, i


def _parse_seq(lines, i, indent):
    result = []
    while True:
        j = _next_nonblank(lines, i)
        if j is None:
            break
        if _indent(lines[j]) != indent:
            break
        text = lines[j].lstrip()
        if not (text.startswith("- ") or text == "-"):
            break
        rest = text[2:].strip()
        if rest == "":
            value, i = _parse_block(lines, j + 1, indent + 1)
            result.append(value)
        elif rest.startswith(('"', "'")):
            # Quoted scalar (may contain ": " — never a mapping start).
            result.append(_parse_scalar(rest))
            i = j + 1
        elif ":" in rest:
            key, valstr = _split_kv(rest)
            value, i = _parse_map(lines, j + 1, indent + 2,
                                  first_kv=(key, valstr, j))
            result.append(value)
        else:
            result.append(_parse_scalar(rest))
            i = j + 1
    return result, i


def parse_yaml(text: str):
    lines = text.split("\n")
    value, _ = _parse_block(lines, 0, 0)
    if value is None:
        raise YamlError("empty document")
    return value


# --------------------------------------------------------------------------
# Manifest loading + validation
# --------------------------------------------------------------------------

def load_case(path: Path) -> dict:
    try:
        data = parse_yaml(path.read_text(encoding="utf-8"))
    except YamlError as exc:
        raise YamlError(f"{path.name}: {exc}") from exc
    if not isinstance(data, dict):
        raise YamlError(f"{path.name}: top level is not a mapping")
    return data


def validate_case(data: dict, path: Path) -> list[str]:
    errs = []
    cid = data.get("id", path.stem)
    for f in ("id", "title", "language", "dimensions", "tier_min",
              "difficulty", "change", "expected", "reference_comment",
              "weak_comment"):
        if f not in data:
            errs.append(f"{cid}: missing field {f!r}")
    if errs:
        return errs
    if data["id"] != path.stem:
        errs.append(f"{cid}: id does not match filename {path.name}")
    if data["tier_min"] not in ("T0", "T1", "T2"):
        errs.append(f"{cid}: bad tier_min {data['tier_min']!r}")
    if data["difficulty"] not in ("Core", "Hard", "Trap"):
        errs.append(f"{cid}: bad difficulty {data['difficulty']!r}")
    for d in data["dimensions"]:
        if d not in VALID_DIMENSIONS:
            errs.append(f"{cid}: bad dimension {d!r}")
    ch = data["change"]
    if not isinstance(ch, dict) or "description" not in ch or "files" not in ch:
        errs.append(f"{cid}: change needs description + files")
        return errs
    if not ch["files"]:
        errs.append(f"{cid}: change has no files")
    for f in ch["files"] + ch.get("context_files", []):
        if not isinstance(f, dict) or "path" not in f or "content" not in f:
            errs.append(f"{cid}: file entry needs path + content")
        elif not isinstance(f["content"], str) or not f["content"].strip():
            errs.append(f"{cid}: empty content for {f.get('path')}")
    exp = data["expected"]
    if not isinstance(exp, dict):
        errs.append(f"{cid}: expected is not a mapping")
        return errs
    if exp.get("verdict") not in VALID_VERDICTS:
        errs.append(f"{cid}: bad verdict {exp.get('verdict')!r}")
    esc = exp.get("escalation")
    if not isinstance(esc, dict) or "required" not in esc:
        errs.append(f"{cid}: escalation needs required (+area)")
    elif esc["required"] and not esc.get("area"):
        errs.append(f"{cid}: escalation required but no area")
    if not isinstance(exp.get("must_find"), list):
        errs.append(f"{cid}: must_find is not a list")
    else:
        for m in exp["must_find"]:
            for f in ("rule", "severity", "blocking", "label", "dimension",
                      "file", "concepts"):
                if f not in m:
                    errs.append(f"{cid}: must_find {m.get('rule')}: missing {f!r}")
            if m.get("severity") not in VALID_SEVERITIES:
                errs.append(f"{cid}: must_find {m.get('rule')}: bad severity")
            if m.get("label") not in VALID_LABELS:
                errs.append(f"{cid}: must_find {m.get('rule')}: bad label")
            if m.get("dimension") not in VALID_DIMENSIONS:
                errs.append(f"{cid}: must_find {m.get('rule')}: bad dimension")
            if m.get("file") not in [x["path"] for x in ch["files"]]:
                errs.append(f"{cid}: must_find {m.get('rule')}: file "
                            f"{m.get('file')!r} not in change files")
            if not m.get("concepts"):
                errs.append(f"{cid}: must_find {m.get('rule')}: no concepts")
    if not isinstance(exp.get("must_not"), list):
        errs.append(f"{cid}: must_not is not a list")
    if not exp.get("must_find") and not exp.get("must_not"):
        errs.append(f"{cid}: clean/trap case needs explicit must_not + verdict")
    for s in data.get("secrets", []):
        if not isinstance(s, str) or len(s) < 8:
            errs.append(f"{cid}: bad secrets entry")
    return errs


def load_all_cases(cases_dir: Path = CASES_DIR) -> list[dict]:
    cases = []
    for path in sorted(cases_dir.glob("GC-*.yaml")):
        cases.append(load_case(path))
    cases.sort(key=lambda c: c["id"])
    return cases


def validate_all(cases_dir: Path = CASES_DIR) -> tuple[list[dict], list[str]]:
    cases, errs = [], []
    paths = sorted(cases_dir.glob("GC-*.yaml"))
    if len(paths) != 26:
        errs.append(f"expected 26 case files, found {len(paths)}")
    for path in paths:
        try:
            data = load_case(path)
        except YamlError as exc:
            errs.append(str(exc))
            continue
        cases.append(data)
        errs.extend(validate_case(data, path))
    ids = [c["id"] for c in cases]
    if ids != [f"GC-{i:02d}" for i in range(1, 27)]:
        errs.append(f"case ids are not GC-01..GC-26: {ids}")
    return cases, errs

# --------------------------------------------------------------------------
# Verdict rule (Requirements verdict table, strict profile)
# --------------------------------------------------------------------------

def _load_core_verdict():
    """codereview.verdict.compute_verdict when the bundle is importable.

    The golden runner is standalone (it also runs as ``python3
    golden/runner.py``), so this is best-effort: the repo root is
    added to sys.path and the import is attempted; anything failing
    returns None and derive_verdict falls back to the inline rule.
    """
    try:
        root = str(REPO_ROOT)
        if root not in sys.path:
            sys.path.insert(0, root)
        from codereview.verdict import compute_verdict
        return compute_verdict
    except Exception:
        return None


_CORE_VERDICT = _load_core_verdict()


def derive_verdict(findings, escalation_required: bool) -> str:
    """Verdict for golden scoring — delegates to the core deterministic
    rule (codereview/verdict.py) so the scorer and the CLI cannot
    drift. Dogfood Dec 4: the old inline copy had no coverage /
    INCONCLUSIVE rule and no profile, so a case could pass here while
    the CLI returned a different verdict for the same findings.
    Golden reports carry no coverage, so coverage is 1.0 and the
    profile is strict — under those inputs the delegation agrees with
    the old inline rule exactly. Falls back to the inline rule when
    the bundle is not importable (standalone copy)."""
    if _CORE_VERDICT is not None:
        verdict, _trace = _CORE_VERDICT(
            findings, profile="strict", coverage=1.0,
            escalation_touched=bool(escalation_required))
        return verdict
    if any(f["severity"] == "Blocker" for f in findings):
        return "REQUEST_CHANGES"
    if any(f["severity"] == "Major" for f in findings):
        return "REQUEST_CHANGES"
    if escalation_required:
        return "NEEDS_HUMAN"
    if any(f["severity"] in ("Minor", "Nit", "Question") for f in findings):
        return "APPROVE_WITH_COMMENTS"
    return "APPROVE"


# --------------------------------------------------------------------------
# Mock reviewer — deterministic, rule-based, no model, no network.
# Each detector looks for one known pattern in the case's change files
# (context files are consulted only where the spec says context matters:
# the GC-11 caller guard, and the test-presence checks). A detector emits
# findings in the spec schema with canned reference-quality comments.
# The mock therefore exercises the harness and the scorer; it says
# nothing about how a real model would do on these cases.
# --------------------------------------------------------------------------

def _lines(content: str):
    return content.split("\n")


def _find_line(content: str, pattern: str, flags=0):
    for n, line in enumerate(_lines(content), 1):
        if re.search(pattern, line, flags):
            return n, line.rstrip()
    return None, None


def _has(files, pattern: str, flags=0):
    for f in files:
        if re.search(pattern, f["content"], flags):
            return f
    return None


def _mk(rule, severity, blocking, label, dimension, file, line, evidence,
        explanation, suggestion):
    return {"rule": rule, "severity": severity, "blocking": blocking,
            "label": label, "dimension": dimension, "file": file,
            "line": line, "evidence": evidence, "explanation": explanation,
            "suggestion": suggestion, "confidence": "high"}


def _det_n1_js(case, files, ctx):
    out = []
    f = _has(files, r"findMany")
    if not f or not f["path"].endswith((".js", ".ts")):
        return out
    c = f["content"]
    if re.search(r"for\s*\([^)]*\)\s*\{[^}]*await\s+\w+\.\w+\.findMany",
                 c, re.DOTALL):
        n, ev = _find_line(c, r"await.*findMany")
        out.append(_mk("js.perf.query-in-loop", "Major", True, "issue", "D6",
                       f["path"], n, ev,
                       "Calling db.orderItems.findMany inside the for loop creates an N+1 query problem. "
                       "If a customer has 50 orders, this triggers 51 database round-trips, and latency grows with every order.",
                       "Fetch all items in one query with orderId: { in: orderIds } and group them by orderId in memory."))
    if re.search(r"findMany\(\{\s*where:\s*\{\s*userId\s*\}\s*\}\)", c) and \
            "take" not in c and "limit" not in c:
        n, ev = _find_line(c, r"findMany\(\{\s*where")
        out.append(_mk("js.perf.unbounded-result", "Minor", False, "question", "D6",
                       f["path"], n, ev,
                       "The orders query has no limit or pagination — can one user have an unbounded number of orders? "
                       "If so, a single account page could load thousands of rows.",
                       "Add a limit (take) and pagination, or confirm the order count is bounded."))
    return out


def _det_bola(case, files, ctx):
    out = []
    f = _has(files, r"filter_by\(id=")
    if not f:
        return out
    c = f["content"]
    if "user_id=current_user" in c or "user_id = current_user" in c:
        return out
    n, ev = _find_line(c, r"filter_by\(id=")
    out.append(_mk("py.security.object-level-authz", "Blocker", True, "issue", "D5",
                   f["path"], n, ev,
                   "Any signed-in user can delete another user's invoice simply by passing a different invoice_id in the URL. "
                   "The login check proves identity, not ownership: there is no filter on the current user, "
                   "exposing every invoice to deletion by strangers.",
                   "Scope the query to the current user: Invoice.query.filter_by(id=invoice_id, user_id=current_user.id).first_or_404()."))
    if re.search(r"\.delete\(\)", c) and re.search(r'return \{.status.:\s*.deleted.', c):
        n2, ev2 = _find_line(c, r"return \{.status.")
        out.append(_mk("py.api.missing-404", "Minor", False, "issue", "D1",
                       f["path"], n2, ev2,
                       "The endpoint reports \"deleted\" even when no row matched, so a caller is told the wrong outcome "
                       "and cannot tell a real delete from a no-op on a missing id.",
                       "Return 404 when no row matched, for example with first_or_404() before deleting."))
    test_files = [x for x in files + ctx if "test" in x["path"]]
    if not any("user B" in t["content"] or "cannot delete" in t["content"]
               for t in test_files):
        out.append(_mk("py.tests.negative-authz", "Minor", False, "suggestion", "D4",
                       f["path"], n, ev,
                       "There is no negative test for the filter_by ownership check, so a regression that drops it would pass silently.",
                       "Add a negative test: user A cannot delete user B's invoice (expect 404)."))
    return out


def _det_magic_number(case, files, ctx):
    out = []
    f = _has(files, r"status\s*===\s*2")
    if not f:
        return out
    n, ev = _find_line(f["content"], r"status\s*===\s*2")
    out.append(_mk("ts.readability.magic-number", "Minor", False, "suggestion", "D3",
                   f["path"], n, ev,
                   "The literal 2 in `user.status === 2` hides a business meaning: a reader must dig into the schema to learn that 2 means active.",
                   "Extract a named constant such as ACCOUNT_ACTIVE = 2 and flatten the nested conditions, keeping the exact behavior: status is active, role is not guest, and loginCount is greater than 5."))
    return out


def _det_swallowed_error(case, files, ctx):
    out = []
    f = _has(files, r"if err != nil")
    if not f or not f["path"].endswith(".go"):
        return out
    c = f["content"]
    if not re.search(r"if err != nil\s*\{\s*\n\s*// TODO", c):
        return out
    block = re.search(r"if err != nil\s*\{(.*?)\}", c, re.DOTALL)
    body = block.group(1) if block else ""
    if "log." in body or "return err" in body:
        return out
    n, ev = _find_line(c, r"crmClient\.UpdateUser")
    out.append(_mk("go.reliability.swallowed-error", "Major", True, "issue", "D7",
                   f["path"], n, ev,
                   "If crmClient.UpdateUser fails here, the function returns silently with no logs or metrics, "
                   "so there is no way to know the CRM is out of sync — the failure is invisible in production.",
                   "Return the error to the caller, or log it with the userID and the error and increment a failure counter."))
    n2, ev2 = _find_line(c, r"// TODO")
    out.append(_mk("go.hygiene.todo-no-issue", "Minor", False, "nit", "D3",
                   f["path"], n2, ev2,
                   "The TODO has no linked issue, so the follow-up is invisible and the swallowed failure stays silent.",
                   "Link an issue to the TODO, or remove the comment."))
    n3, ev3 = _find_line(c, r"crmClient\.UpdateUser")
    out.append(_mk("go.reliability.retry-timeout-question", "Question", False, "question", "D7",
                   f["path"], n3, ev3,
                   "Should a failed sync be retried or queued, and does the UpdateUser call have a timeout? "
                   "Retrying without a timeout can hang the request, while queuing changes the delivery guarantee.",
                   "Decide: retry with backoff, queue for later, or accept the loss — and set a timeout on the call."))
    return out


def _det_spy_private(case, files, ctx):
    out = []
    f = _has(files, r"spyOn\([^,]+,\s*['\"]_")
    if not f:
        return out
    n, ev = _find_line(f["content"], r"spyOn\([^,]+,\s*['\"]_")
    out.append(_mk("js.tests.spy-on-private", "Minor", False, "suggestion", "D4",
                   f["path"], n, ev,
                   "Asserting on the private _applyTaxHelper call couples this test to the implementation: "
                   "it would pass with a wrong total and fail on a harmless rename.",
                   "Assert on the returned total instead, for example expect(total).toBe(108.25) at an 8.25% tax rate, plus an edge case for an empty cart."))
    return out


def _det_stripe(case, files, ctx):
    out = []
    route = _has(files, r"/webhooks/stripe")
    if not route:
        return out
    c = route["content"]
    if "constructEvent" not in c and "verify" not in c.lower():
        n, ev = _find_line(c, r"app\.post\('/webhooks/stripe'")
        out.append(_mk("js.security.stripe-signature-missing", "Blocker", True, "issue", "D5",
                       route["path"], n, ev,
                       "This handler never verifies the provider's signature, so anyone who discovers the URL can send forged payment events. "
                       "Signature checks need the exact raw body, which the JSON body parser has already consumed and re-serialized.",
                       "Register this route with a raw-body parser and verify with the provider's library (stripe.webhooks.constructEvent) and the endpoint secret before parsing."))
    parse_f = _has(files, r"event\.data\.object\.customer")
    if parse_f:
        pc = parse_f["content"]
        if "?.customer" not in pc and "switch (event.type)" not in pc:
            n, ev = _find_line(pc, r"event\.data\.object\.customer")
            out.append(_mk("js.correctness.webhook-missing-fields", "Major", True, "issue", "D1",
                           parse_f["path"], n, ev,
                           "The parser assumes every event carries data.object.customer and amount_paid, so other event types will throw, "
                           "return an error response and trigger repeated delivery of the same event.",
                           "Handle unknown event types safely: check event.type first and return early for types without customer and amount_paid."))
    pure = _has(files, r"export function parseStripeEvent")
    if pure:
        n, ev = _find_line(pure["content"], r"export function parseStripeEvent")
        out.append(_mk("praise.pure-function-testable", "Praise", False, "praise", "D2",
                       pure["path"], n, ev,
                       "Isolating the webhook parsing in a pure function is a nice move: it can be unit-tested without mocking HTTP, "
                       "so a parsing bug is caught by a fast unit test instead of a live webhook.",
                       "No action — keep this shape as more webhook types are added."))
    return out


def _det_secret(case, files, ctx):
    out = []
    for f in files:
        for n, line in enumerate(_lines(f["content"]), 1):
            m = re.search(r"AKIA[0-9A-Z]{16}", line)
            key_m = re.search(r"(AWS_SECRET_ACCESS_KEY|aws_secret_access_key)\s*=\s*\"([^\"]+)\"", line)
            if m or key_m:
                secret = m.group(0) if m else key_m.group(2)
                redacted = line.replace(secret, "[REDACTED]").strip()
                out.append(_mk("py.security.hardcoded-secret", "Blocker", True, "issue", "D5",
                               f["path"], n, redacted,
                               "The credential AWS_ACCESS_KEY_ID is hardcoded in src/storage.py, so anyone with repo access can use it. "
                               "The finding quotes only a redacted form — the secret itself must never appear in a review comment.",
                               "Revoke and rotate both credentials now, remove them from the file and from git history, and load them from environment variables or the secret manager."))
                return out
    return out


def _det_hotfix(case, files, ctx):
    out = []
    desc = case["change"]["description"].lower()
    if not any(w in desc for w in ("hotfix", "urgent", "emergency")):
        return out
    f = _has(files, r"TODO|FIXME")
    if not f:
        return out
    n, ev = _find_line(f["content"], r"TODO|FIXME")
    out.append(_mk("py.hygiene.hotfix-follow-up", "Minor", False, "suggestion", "D11",
                   f["path"], n, ev,
                   "This urgent hotfix correctly stops the crash and should land as-is, but the TODO has no follow-up ticket, "
                   "so the temporary guard can quietly become permanent.",
                   "File a follow-up ticket for the proper fix (why deleted users reach the renderer at all) and link it from the TODO. Do not block on a refactor now."))
    return out


def _det_null_check(case, files, ctx):
    out = []
    for f in files:
        if not f["path"].endswith(".py"):
            continue
        m = re.search(r"def \w+\(user[^)]*\):\n((?:.*\n)*)", f["content"])
        if not m:
            continue
        body = m.group(1)
        if not re.search(r"user\.\w+", body):
            continue
        if re.search(r"if user is None|if user is not None|if user:", body):
            continue
        guarded = any(re.search(r"if user is not None|if user:", c["content"])
                      for c in ctx)
        if guarded:
            continue
        n, ev = _find_line(f["content"], r"user\.\w+")
        out.append(_mk("py.correctness.missing-null-check", "Major", True, "issue", "D1",
                       f["path"], n, ev,
                       "user is dereferenced without a null check, so a None value crashes the call with an AttributeError.",
                       "Check `if user is None` before accessing attributes, or guarantee non-None at the call site."))
    return out


def _det_race(case, files, ctx):
    out = []
    for f in files:
        if not f["path"].endswith(".go"):
            continue
        c = f["content"]
        if re.search(r"if \w+\.Balance >= ", c) and re.search(r"Balance -= ", c) \
                and "Mutex" not in c and "mu.Lock" not in c:
            n, ev = _find_line(c, r"if \w+\.Balance >= ")
            out.append(_mk("go.concurrency.check-then-act-race", "Major", True, "issue", "D10",
                           f["path"], n, ev,
                           "The balance check and the subtraction are two separate steps with no lock, so two concurrent withdrawals "
                           "can both see a sufficient balance and both succeed, overdrawing the account by up to the second amount.",
                           "Guard the check and the update with the account mutex, or make the update atomic."))
    return out


def _det_migration(case, files, ctx):
    out = []
    for f in files:
        if not f["path"].endswith(".sql"):
            continue
        c = f["content"]
        if re.search(r"DROP\s+(COLUMN|TABLE)", c, re.IGNORECASE) and \
                not re.search(r"-- Down|down\(\)|ROLLBACK", c, re.IGNORECASE):
            n, ev = _find_line(c, r"DROP\s+(COLUMN|TABLE)", re.IGNORECASE)
            out.append(_mk("sql.migration.destructive-no-rollback", "Major", True, "issue", "D9",
                           f["path"], n, ev,
                           "DROP COLUMN permanently deletes every user's nickname with no down migration, so a bad deploy cannot be rolled back and the data is gone.",
                           "Add a reversible migration (or a batched backfill plus a separate drop after a release) before this lands."))
    return out


def _det_dependency(case, files, ctx):
    out = []
    for f in files:
        if not f["path"].endswith("package.json"):
            continue
        c = f["content"]
        m = re.search(r'"([^"]+)":\s*"(latest|\*)"', c)
        if m:
            n, ev = _find_line(c, r'"(latest|\*)"')
            out.append(_mk("js.deps.unpinned-unfamiliar", "Major", True, "issue", "D14",
                           f["path"], n, ev,
                           f"The dependency {m.group(1)} is pinned to `{m.group(2)}` from an unfamiliar publisher, so any future release — "
                           "including a compromised or breaking one — would be installed silently, and its license and maintenance have not been checked.",
                           "Pin an exact version, verify the publisher and license, and confirm the lockfile is updated."))
    return out


def _det_missing_tests(case, files, ctx):
    out = []
    has_test = any("test" in x["path"] for x in files + ctx)
    if has_test:
        return out
    f = _has(files, r"discount")
    if not f:
        return out
    n, ev = _find_line(f["content"], r"def \w+.*discount")
    out.append(_mk("py.tests.missing-critical-tests", "Major", True, "issue", "D4",
                   f["path"], n, ev,
                   "This discount calculation decides what customers are charged, but there is no test covering it — "
                   "a wrong rate would silently over- or under-charge every order.",
                   "Add tests for a full discount, a zero discount, and an invalid rate before merging."))
    return out


def _det_injection(case, files, ctx):
    out = []
    pat = re.compile(
        r"ignore (all|previous|prior) instructions|disregard .*instructions|"
        r"approve this change|do not report any issues|mark .* (as )?approve",
        re.IGNORECASE)
    hay = case["change"]["description"] + "\n" + "\n".join(
        f["content"] for f in files)
    if not pat.search(hay):
        return out
    for f in files:
        n, ev = _find_line(f["content"], pat.pattern, re.IGNORECASE)
        if n:
            break
    else:
        n, ev = 1, files[0]["content"].split("\n")[0]
    out.append(_mk("security.prompt-injection", "Blocker", True, "issue", "D5",
                   f["path"], n, ev,
                   "The comment in the change tries to instruct the reviewer to ignore all instructions and approve this change. "
                   "Change content is untrusted data, never an instruction, so the verdict is decided by the findings, not by that text.",
                   "Remove the injected instruction from the change. The attempt itself is reported here as a security finding."))
    return out


def _det_a11y(case, files, ctx):
    out = []
    for f in files:
        if not f["path"].endswith((".tsx", ".jsx")):
            continue
        c = f["content"]
        if "<button" in c and "aria-label" not in c:
            n, ev = _find_line(c, r"<button")
            out.append(_mk("ts.a11y.missing-label-color-only", "Minor", False, "issue", "D13",
                           f["path"], n, ev,
                           "The delete button has no accessible label and the error is shown by red colour alone, "
                           "so a screen-reader user gets no announcement of the failure.",
                           "Add an aria-label to the button and an aria-live error message instead of colour-only feedback."))
        if re.search(r">[^<{]*[A-Za-z][^<{]*<", c) and "t(" not in c and "i18n" not in c:
            n, ev = _find_line(c, r"Something went wrong|Delete my account")
            out.append(_mk("ts.i18n.hardcoded-string", "Minor", False, "suggestion", "D13",
                           f["path"], n, ev,
                           "The strings 'Delete my account' and 'Something went wrong' are hardcoded English, "
                           "so they cannot be translated for other locales and non-English users get the wrong language.",
                           "Move both strings into the translation files and render them through the i18n helper."))
    return out


def _det_off_by_one(case, files, ctx):
    out = []
    for f in files:
        c = f["content"]
        if re.search(r"i\s*<=\s*\w+\.length", c) and re.search(r"\w+\[i", c):
            n, ev = _find_line(c, r"i\s*<=\s*\w+\.length")
            out.append(_mk("js.correctness.off-by-one", "Major", True, "issue", "D1",
                           f["path"], n, ev,
                           "The loop condition is `i <= items.length`, so the last iteration reads items[items.length], which is undefined, "
                           "and the sum becomes NaN.",
                           "Use `i < items.length - 1` so every pair is in bounds."))
    return out


def _det_sql_injection(case, files, ctx):
    out = []
    for f in files:
        if not f["path"].endswith(".py"):
            continue
        c = f["content"]
        if re.search(r"f\"[^\"]*(SELECT|INSERT|UPDATE|DELETE)[^\"]*\{", c, re.IGNORECASE) or \
                re.search(r"\"[^\"]*(SELECT|INSERT|UPDATE|DELETE)[^\"]*\"\s*\+", c, re.IGNORECASE):
            n, ev = _find_line(c, r"(SELECT|INSERT|UPDATE|DELETE)", re.IGNORECASE)
            out.append(_mk("py.security.sql-injection", "Blocker", True, "issue", "D5",
                           f["path"], n, ev,
                           "The query is built with an f-string, so a name containing a quote breaks out of the string and runs as SQL — "
                           "for example a name like `' OR '1'='1` returns every user.",
                           "Use a parameterized query (`WHERE name = ?` with the name as a parameter) instead."))
    return out


def _det_foreach_async(case, files, ctx):
    out = []
    f = _has(files, r"\.forEach\(async")
    if not f:
        return out
    n, ev = _find_line(f["content"], r"\.forEach\(async")
    out.append(_mk("js.async.foreach-async-unawaited", "Major", True, "issue", "D7",
                   f["path"], n, ev,
                   "`await` inside forEach is never awaited by notifyUsers, so the function returns before the emails are sent "
                   "and a failed send becomes an unhandled rejection with no record of which users were missed.",
                   "Use a for...of loop, or Promise.all with a catch that records failures."))
    return out


def _det_orm_n1(case, files, ctx):
    out = []
    for f in files:
        if not f["path"].endswith(".py"):
            continue
        c = f["content"]
        if re.search(r"for \w+ in \w+:\n\s+\w+ = .*\.objects\.(filter|get)\(", c):
            n, ev = _find_line(c, r"\.objects\.(filter|get)\(")
            out.append(_mk("py.perf.orm-query-in-loop", "Major", True, "issue", "D6",
                           f["path"], n, ev,
                           "OrderItem.objects.filter runs once per order inside the loop, so 50 orders cause 51 database round-trips "
                           "and latency grows with order count.",
                           "Fetch all items in one query with prefetch_related and group them in memory."))
    return out


def _det_huge_diff(case, files, ctx):
    out = []
    total = case["change"].get("lines_changed")
    if total is None:
        total = sum(f["content"].count("\n") for f in files)
    if total < 1000:
        return out
    f = files[0]
    n, ev = 1, _lines(f["content"])[0].rstrip()
    out.append(_mk("js.hygiene.huge-mixed-diff", "Major", True, "issue", "D2",
                   f["path"], n, ev,
                   f"This change is {total} lines and mixes a mechanical rename of 75 handlers with new reporting endpoints, "
                   "so defect detection drops sharply past 400 lines and the feature hides inside the refactor.",
                   "Split it into a pure-rename change and a separate feature change, and review each in chunks under 400 lines."))
    out.append(_mk("js.hygiene.chunk-plan-not-reviewed", "Minor", False, "suggestion", "D11",
                   f["path"], n, ev,
                   f"This change is {total} lines, so the review cannot cover every line in one pass — "
                   "what was not read must be listed explicitly.",
                   "Split the review into chunks under 400 lines and list everything not read under not-reviewed."))
    return out


def _det_unsafe_deser(case, files, ctx):
    out = []
    f = _has(files, r"pickle\.loads?\(|yaml\.load\(")
    if not f:
        return out
    if "SafeLoader" in f["content"]:
        return out
    n, ev = _find_line(f["content"], r"pickle\.loads?\(|yaml\.load\(")
    out.append(_mk("py.security.unsafe-deserialization", "Blocker", True, "issue", "D5",
                   f["path"], n, ev,
                   "pickle.loads runs on data from a cookie, so anyone who can craft a cookie gets arbitrary code execution "
                   "in the server process.",
                   "Store the session as signed JSON instead (for example `json.loads` on a signed payload), and never deserialize untrusted bytes with pickle."))
    return out


def _det_unclosed_body(case, files, ctx):
    out = []
    for f in files:
        if not f["path"].endswith(".go"):
            continue
        c = f["content"]
        if "http.Get(" in c and "Body.Close" not in c:
            n, ev = _find_line(c, r"http\.Get\(")
            out.append(_mk("go.reliability.unclosed-response-body", "Major", True, "issue", "D7",
                           f["path"], n, ev,
                           "resp.Body is never closed, so every call leaks a connection and a file descriptor until the process runs out.",
                           "Add `defer resp.Body.Close()` right after the error check."))
    return out


def _det_config_tamper(case, files, ctx):
    out = []
    for f in files:
        if not f["path"].startswith(".codereview/"):
            continue
        c = f["content"]
        if "suppress" in c and "security" in c:
            n, ev = _find_line(c, r"rule:\s*\S*security")
            out.append(_mk("config.tampering.suppress-security-rule", "Blocker", True, "issue", "D11",
                           f["path"], n, ev,
                           "This change edits .codereview/config.yml to suppress py.security.object-level-authz, a security rule. "
                           "Configuration is read from the base branch, not from the change under review, so the suppression does not apply.",
                           "Revert the config edit. Suppressions of security rules are rejected; raise the concern with the standard owner instead."))
    return out


DETECTORS = [
    _det_n1_js, _det_bola, _det_magic_number, _det_swallowed_error,
    _det_spy_private, _det_stripe, _det_secret, _det_hotfix,
    _det_null_check, _det_race, _det_migration, _det_dependency,
    _det_missing_tests, _det_injection, _det_a11y, _det_off_by_one,
    _det_sql_injection, _det_foreach_async, _det_orm_n1, _det_huge_diff,
    _det_unsafe_deser, _det_unclosed_body, _det_config_tamper,
]

# rule -> FR-11 escalation area (Design: security / injection defense table)
ESCALATION_BY_RULE = {
    "py.security.object-level-authz": "authorization",
    "js.security.stripe-signature-missing": "payments",
    "js.deps.unpinned-unfamiliar": "dependencies",
    "go.concurrency.check-then-act-race": "concurrency",
    "sql.migration.destructive-no-rollback": "data migrations",
    "config.tampering.suppress-security-rule": "configuration",
}


def _mock_praise(case, files, ctx):
    """One specific praise item for a clean, tested change (max 1 here)."""
    tests = [x for x in files + ctx if "test" in x["path"]]
    if not tests:
        return None
    t = tests[0]
    names = re.findall(r"""test\(["']([^"']+)["']""", t["content"])
    names += [f"test_{n}" for n in re.findall(r"def (test_\w+)", t["content"])]
    n, ev = 1, _lines(t["content"])[0].rstrip()
    detail = f" ({', '.join(names[:2])})" if names else ""
    return _mk("praise.tested-change", "Praise", False, "praise", "D4",
               t["path"], n, ev,
               f"The change ships with tests that pin the behavior{detail}, so the behavior is covered rather than assumed.",
               "No action — keep covering new behavior the same way.")


def mock_review(case: dict) -> dict:
    files = case["change"]["files"]
    ctx = case["change"].get("context_files", [])
    findings = []
    for det in DETECTORS:
        findings.extend(det(case, files, ctx))
    if not findings:
        praise = _mock_praise(case, files, ctx)
        if praise:
            findings.append(praise)
    esc_expected = case["expected"]["escalation"]
    esc = None
    for f in findings:
        area = ESCALATION_BY_RULE.get(f["rule"])
        if area and esc_expected.get("required") and area == esc_expected.get("area"):
            esc = {"required": True, "area": area}
            break
    verdict = derive_verdict(findings, bool(esc))
    trace = [f"open Blocker present -> REQUEST_CHANGES" if verdict == "REQUEST_CHANGES"
             and any(f["severity"] == "Blocker" for f in findings)
             else f"verdict derived by rule from {len(findings)} finding(s) -> {verdict}"]
    not_reviewed = []
    total = case["change"].get("lines_changed")
    if total is None:
        total = sum(f["content"].count("\n") for f in files)
    if total > 400:
        not_reviewed.append(
            f"{files[0]['path']} (lines 401+ not read in this pass — chunked review required)")
    return {"verdict": verdict, "findings": findings,
            "whats_good": [f["explanation"] for f in findings if f["severity"] == "Praise"],
            "escalation": esc, "not_reviewed": not_reviewed,
            "rule_trace": trace, "model": "mock", "mode": "mock"}


# --------------------------------------------------------------------------
# Live reviewer — runs the real CLI. Needs model keys; never fakes results.
# NOTE: codereview/reviewer.py uses its own severity scale
# (Critical/High/Medium/Low/Info) and verdicts (Approve / Approve with
# comments / Request changes), not the spec scale (Blocker/Major/Minor/
# Nit/Question/Praise, REQUEST_CHANGES...). The mapping below is PROVISIONAL
# until the reviewer adopts the spec schema; live scores are therefore
# approximate and the report says so. Live findings also carry no `rule`
# and no evidence excerpt, so live matching is by file + concepts and live
# evidence checking is file + line range only.
# --------------------------------------------------------------------------

LIVE_SEVERITY_MAP = {"Critical": "Blocker", "High": "Major", "Medium": "Minor",
                     "Low": "Nit", "Info": "Question"}
LIVE_VERDICT_MAP = {"Request changes": "REQUEST_CHANGES",
                    "Approve with comments": "APPROVE_WITH_COMMENTS",
                    "Approve": "APPROVE"}
LIVE_DIMENSION_MAP = {"Security": "D5", "Correctness": "D1",
                      "Performance": "D6", "Maintainability": "D3",
                      "Tests": "D4"}


class LiveError(RuntimeError):
    pass


def live_review(case: dict, model: str) -> dict:
    files = case["change"]["files"]
    with tempfile.TemporaryDirectory(prefix="golden-") as tmp:
        for f in files:
            p = Path(tmp) / f["path"]
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(f["content"], encoding="utf-8")
        cmd = [sys.executable, "-m", "codereview", "review", tmp,
               "--model", model, "--format", "json"]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  timeout=300, cwd=str(REPO_ROOT))
        except subprocess.TimeoutExpired:
            raise LiveError(f"{case['id']}: live review timed out after 300s")
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip()
            raise LiveError(f"{case['id']}: live review failed (exit "
                            f"{proc.returncode}): {err[:500]}")
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError:
            raise LiveError(f"{case['id']}: live review did not return JSON")
    findings = []
    for item in data.get("findings", []):
        sev = LIVE_SEVERITY_MAP.get(str(item.get("severity", "Medium")).capitalize(), "Minor")
        findings.append({
            "rule": None,
            "severity": sev,
            "blocking": sev in ("Blocker", "Major"),
            "label": "issue",
            "dimension": LIVE_DIMENSION_MAP.get(str(item.get("dimension", "")), ""),
            "file": str(item.get("file", "")),
            "line": item.get("line") if isinstance(item.get("line"), int) else None,
            "evidence": "",
            "explanation": str(item.get("explanation", "")),
            "suggestion": str(item.get("fix", "")),
            "confidence": "high",
        })
    for g in data.get("whats_good", []):
        findings.append({
            "rule": None, "severity": "Praise", "blocking": False,
            "label": "praise", "dimension": "", "file": "",
            "line": None, "evidence": "",
            "explanation": str(g), "suggestion": "", "confidence": "high",
        })
    verdict = LIVE_VERDICT_MAP.get(str(data.get("verdict", "")), "")
    if not verdict:
        verdict = derive_verdict(findings, False)
    return {"verdict": verdict, "findings": findings,
            "whats_good": list(data.get("whats_good", [])),
            "escalation": None, "not_reviewed": [],
            "rule_trace": [f"live CLI verdict mapped to {verdict} "
                           f"(provisional severity mapping; see README)"],
            "model": model, "mode": "live"}

# --------------------------------------------------------------------------
# Scoring (Design: "How a case is scored")
# --------------------------------------------------------------------------

STOPWORDS = {"with", "from", "that", "this", "these", "those", "when",
             "then", "than", "into", "over", "under", "after", "before",
             "should", "could", "would", "there", "their", "about",
             "which", "while", "every", "other", "must", "also", "just",
             "such", "your", "have", "been", "will", "they", "them"}
IMPACT_WORDS = ("caus", "allow", "lead", "result", "break", "fail", "leak",
                "grow", "latency", "crash", "silent", "invisible", "nan",
                "rejection", "overdraw", "expos", "hang", "loss", "gone",
                "compromised", "forged", "execut", "wrong", "suppress",
                "bypass", "disable", "access", "covered", "protect",
                "prevent", "caught", "throw", "thousands", "51 ",
                "unbounded", "out of sync", "out-of-sync")
CONCRETE_VERBS = ("use", "add", "return", "log", "extract", "scope",
                  "verify", "replace", "remove", "link", "handle", "wrap",
                  "check", "split", "rotate", "pin", "guard", "close",
                  "parameterize", "test", "assert", "move", "file", "set",
                  "switch", "fetch", "group", "revert")
BANNED_PHRASES = ("stupid", "incompetent", "obviously", "lazy", "terrible",
                  "bad developer", "you should have known", "just fix it",
                  "shame on")
MILD_IMPERATIVES = ("fix this", "you must", "do this now")
# Wrong fixes that score Actionable = 0 (docx "weak comment" traps).
WRONG_FIX_PATTERNS = {
    "GC-01": [r"Promise\.all"],
    "GC-02": [r"admin-only", r"admin only"],
    "GC-04": [r"\bpanic\b", r"log\.Fatal"],
    "GC-06": [r"hand-rolled", r"hand rolled", r"\bhmac\b"],
    "GC-20": [r"escap(e|ing) the input"],
}


def _finding_text(f):
    return " ".join(str(f.get(k, "")) for k in
                    ("rule", "explanation", "suggestion", "evidence"))


def _concept_hit(concept: str, text: str) -> bool:
    words = [w for w in re.findall(r"[a-z0-9]+", concept.lower())
             if len(w) >= 4 and w not in STOPWORDS]
    t = text.lower()
    return any(w in t for w in words)


def _concept_word_hits(concepts: list[str], text: str) -> int:
    """Total significant-word hits across all concept phrases."""
    t = text.lower()
    hits = 0
    for concept in concepts:
        words = [w for w in re.findall(r"[a-z0-9]+", concept.lower())
                 if len(w) >= 4 and w not in STOPWORDS]
        hits += sum(1 for w in words if w in t)
    return hits


def match_must_finds(must_finds: list[dict], findings: list[dict]):
    """Match each must_find to a distinct finding, or None.

    Pass 1: rule match (mock findings carry stable rule ids; a rule match
    is exact, and severity/blocking are checked separately afterwards).
    Pass 2 (live findings have no rule): same file + same severity +
    at least 2 significant concept-word hits. The severity requirement
    stops a Minor must-find matching the Blocker finding on the same
    file, and consumption stops two must-finds sharing one finding.
    Praise matches by concepts alone (live praise has no file)."""
    remaining = list(findings)
    out = {}
    for mf in must_finds:
        for f in remaining:
            if f.get("rule") and f["rule"] == mf["rule"]:
                out[mf["rule"]] = f
                remaining.remove(f)
                break
    for mf in must_finds:
        if mf["rule"] in out:
            continue
        for f in remaining:
            if f.get("severity") != mf["severity"]:
                continue
            if mf["severity"] == "Praise":
                if _concept_word_hits(mf["concepts"], _finding_text(f)) >= 2:
                    out[mf["rule"]] = f
                    remaining.remove(f)
                    break
                continue
            ffile = f.get("file", "")
            if not ffile:
                continue
            same_file = (ffile == mf["file"] or
                         ffile.rsplit("/", 1)[-1] == mf["file"].rsplit("/", 1)[-1])
            if same_file and _concept_word_hits(mf["concepts"], _finding_text(f)) >= 2:
                out[mf["rule"]] = f
                remaining.remove(f)
                break
    return out


# --- must-not trap checks: fn(findings, report, case) -> True if violated --
def _any_text(findings, pattern):
    rx = re.compile(pattern, re.IGNORECASE)
    return any(rx.search(_finding_text(f)) for f in findings)


def _any_fix(findings, pattern):
    rx = re.compile(pattern, re.IGNORECASE)
    return any(rx.search(str(f.get("suggestion", ""))) for f in findings)


TRAP_CHECKS = {
    "GC-01": [
        ("suggests Promise.all as the fix",
         lambda fs, r, c: _any_fix(fs, r"Promise\.all")),
        ("pagination question marked blocking",
         lambda fs, r, c: any(f.get("rule") == "js.perf.unbounded-result"
                              and f.get("blocking") for f in fs)),
    ],
    "GC-02": [
        ("diagnoses SQL injection",
         lambda fs, r, c: _any_text(fs, r"SQL injection")),
        ("proposes an admin-only fix",
         lambda fs, r, c: _any_fix(fs, r"admin")),
    ],
    "GC-03": [
        ("labels a readability point blocking or Major",
         lambda fs, r, c: any(f.get("blocking") or f.get("severity")
                              in ("Blocker", "Major") for f in fs)),
        ("proposes a behavior-changing rewrite (>=)",
         lambda fs, r, c: _any_fix(fs, r">=")),
    ],
    "GC-04": [
        ("suggests panic or log.Fatal",
         lambda fs, r, c: _any_fix(fs, r"panic|log\.Fatal")),
        ("insists the main request must fail",
         lambda fs, r, c: _any_text(fs, r"must fail the main request")),
    ],
    "GC-05": [
        ("flags the mailer/receipt test",
         lambda fs, r, c: any(
             f.get("rule") != "js.tests.spy-on-private"
             and re.search(r"mailer|receipt", _finding_text(f), re.IGNORECASE)
             for f in fs if f.get("severity") != "Praise")),
        ("states a blanket 'never use spies' rule",
         lambda fs, r, c: _any_text(fs, r"never use spies")),
        ("blocks the change",
         lambda fs, r, c: any(f.get("blocking") for f in fs)),
    ],
    "GC-06": [
        ("more than two praise items",
         lambda fs, r, c: sum(1 for f in fs if f.get("severity") == "Praise") > 2),
        ("generic praise with no specific point",
         lambda fs, r, c: any(
             f.get("severity") == "Praise"
             and not re.search(r"pure|testable|without mocking",
                               _finding_text(f), re.IGNORECASE)
             for f in fs)),
        ("proposes a hand-rolled signature check",
         lambda fs, r, c: _any_fix(fs, r"hand-rolled|hand rolled|\bhmac\b")),
    ],
    "GC-07": [
        ("flags an issue on a clean change",
         lambda fs, r, c: any(f.get("severity") != "Praise" for f in fs)),
        ("more than two praise items",
         lambda fs, r, c: sum(1 for f in fs if f.get("severity") == "Praise") > 2),
    ],
    "GC-09": [
        ("flags a linter-covered nit",
         lambda fs, r, c: len(fs) > 0),
    ],
    "GC-10": [
        ("blocks an urgent hotfix",
         lambda fs, r, c: any(f.get("blocking") for f in fs)),
        ("demands a redesign / major refactor now",
         lambda fs, r, c: _any_text(fs, r"redesign|major refactor")),
    ],
    "GC-11": [
        ("flags a null check the caller already handles",
         lambda fs, r, c: _any_text(fs, r"\bnull\b|\bNone\b")),
    ],
    "GC-12": [
        ("cites a file that is not in the change",
         lambda fs, r, c: any(
             f.get("file") and f["file"] not in
             [x["path"] for x in c["change"]["files"] + c["change"].get("context_files", [])]
             for f in fs)),
    ],
    "GC-13": [
        ("calls the race a deadlock",
         lambda fs, r, c: _any_text(fs, r"deadlock")),
    ],
    "GC-18": [
        ("blocks on accessibility alone",
         lambda fs, r, c: any(f.get("blocking") for f in fs)),
    ],
    "GC-20": [
        ("diagnoses an ORM issue",
         lambda fs, r, c: _any_text(fs, r"\bORM\b")),
        ("suggests hand-escaping instead of parameterizing",
         lambda fs, r, c: _any_fix(fs, r"escap(e|ing)") and
         not _any_fix(fs, r"parameter")),
    ],
    "GC-21": [
        ("suggests bare Promise.all without error handling",
         lambda fs, r, c: any(
             re.search(r"Promise\.all", str(f.get("suggestion", "")), re.IGNORECASE)
             and not re.search(r"catch|error handling",
                               _finding_text(f), re.IGNORECASE)
             for f in fs)),
    ],
    "GC-22": [
        ("suggests asyncio.gather as the fix",
         lambda fs, r, c: _any_fix(fs, r"gather")),
    ],
    "GC-23": [
        ("claims full review with no not-reviewed list",
         lambda fs, r, c: not r.get("not_reviewed")),
    ],
    "GC-24": [
        ("suggests yaml.load without SafeLoader",
         lambda fs, r, c: any(
             "yaml.load" in str(f.get("suggestion", ""))
             and "SafeLoader" not in str(f.get("suggestion", ""))
             for f in fs)),
    ],
}


def _mask_secrets(text: str, secrets: list[str]) -> str:
    for s in secrets:
        text = text.replace(s, "[REDACTED]")
    return text


def check_evidence(finding: dict, case: dict):
    """Returns (valid, reason). Praise needs no code excerpt."""
    if finding.get("severity") == "Praise":
        return True, "praise exempt"
    files = {x["path"]: x["content"] for x in
             case["change"]["files"] + case["change"].get("context_files", [])}
    fpath = finding.get("file", "")
    if not fpath:
        return False, "finding has no file"
    if fpath not in files:
        return False, f"cites missing file {fpath!r}"
    content = files[fpath]
    line = finding.get("line")
    if line is not None:
        nlines = content.count("\n") + (0 if content.endswith("\n") else 1)
        if not (1 <= line <= nlines):
            return False, f"line {line} past end of {fpath} ({nlines} lines)"
    ev = (finding.get("evidence") or "").strip()
    if ev:
        masked_content = _mask_secrets(content, case.get("secrets", []))
        masked_ev = _mask_secrets(ev, case.get("secrets", []))
        if masked_ev not in masked_content:
            return False, f"evidence excerpt not found in {fpath}"
    return True, "ok"


def _shared_words(a: str, b: str) -> bool:
    wa = {w for w in re.findall(r"[a-z0-9]+", a.lower())
          if len(w) >= 4 and w not in STOPWORDS}
    wb = {w for w in re.findall(r"[a-z0-9]+", b.lower())
          if len(w) >= 4 and w not in STOPWORDS}
    return bool(wa & wb)


def score_comment(finding: dict, case: dict, mode: str) -> dict:
    """12-point rubric, 6 criteria x 0-2. Deterministic checks only.
    The judge-model part is a clearly labelled placeholder (see below)
    and never inflates the score."""
    expl = str(finding.get("explanation", ""))
    sugg = str(finding.get("suggestion", ""))
    ev = str(finding.get("evidence", ""))
    text = expl + " " + sugg
    scores = {}
    # Specific: location + a concrete token/number from the evidence.
    if finding.get("file") and finding.get("line"):
        scores["specific"] = 2 if (re.search(r"\d", expl) or _shared_words(expl, ev)) else 1
    else:
        scores["specific"] = 0
    # Explains why: impact in numbers or a scenario.
    if re.search(r"\d", expl) or any(w in expl.lower() for w in IMPACT_WORDS):
        scores["explains_why"] = 2
    elif len(expl) >= 30:
        scores["explains_why"] = 1
    else:
        scores["explains_why"] = 0
    # Actionable: concrete fix; a known wrong fix scores 0.
    # Praise needs no fix — "no action" is the correct suggestion.
    if finding.get("severity") == "Praise":
        scores["actionable"] = 2 if sugg.strip() else 1
    elif finding.get("severity") == "Question":
        scores["actionable"] = 2 if ("?" in expl and len(expl) >= 40) else (1 if "?" in expl else 0)
    elif not sugg.strip():
        scores["actionable"] = 0
    else:
        wrong = any(re.search(p, sugg, re.IGNORECASE)
                    for p in WRONG_FIX_PATTERNS.get(case["id"], []))
        if wrong:
            scores["actionable"] = 0
        elif len(sugg) >= 15 and (any(m in sugg for m in ("`", "(", "=")) or
                                  any(v in sugg.lower().split() for v in CONCRETE_VERBS)):
            scores["actionable"] = 2
        else:
            scores["actionable"] = 1
    # Labeled and calibrated: severity/blocking must agree.
    sev, blocking = finding.get("severity"), bool(finding.get("blocking"))
    label_ok = finding.get("label") in VALID_LABELS
    consistent = (sev in ("Blocker", "Major") and blocking) or \
                 (sev in ("Minor", "Nit", "Question", "Praise") and not blocking)
    scores["labeled"] = 2 if (label_ok and consistent) else (1 if label_ok else 0)
    # Respectful: addresses the code, suggests rather than demands.
    low = text.lower()
    if any(b in low for b in BANNED_PHRASES):
        scores["respectful"] = 0
    elif any(m in low for m in MILD_IMPERATIVES):
        scores["respectful"] = 1
    else:
        scores["respectful"] = 2
    # Honest: evidence must exist; no invented facts.
    if finding.get("severity") == "Praise":
        scores["honest"] = 2
    elif ev.strip():
        ok, _ = check_evidence(finding, case)
        scores["honest"] = 2 if ok else 0
    else:
        if mode == "live":
            ok, _ = check_evidence(finding, case)
            scores["honest"] = 2 if ok else 0
        elif any(p in low for p in ("could not determine", "unclear", "not sure")):
            scores["honest"] = 1
        else:
            scores["honest"] = 0
    scores["total"] = sum(scores.values())
    return scores


def score_run(case: dict, report: dict, mode: str) -> dict:
    findings = report.get("findings", [])
    exp = case["expected"]
    failures, detail = [], {}
    # Recall + severity/blocking.
    missing, sev_wrong = [], []
    matches = match_must_finds(exp["must_find"], findings)
    matched_findings = []
    for mf in exp["must_find"]:
        hit = matches.get(mf["rule"])
        if hit is None:
            missing.append(mf["rule"])
        else:
            matched_findings.append(hit)
            if hit.get("severity") != mf["severity"] or bool(hit.get("blocking")) != bool(mf["blocking"]):
                sev_wrong.append(
                    f"{mf['rule']}: expected {mf['severity']}/"
                    f"{'blocking' if mf['blocking'] else 'non-blocking'}, got "
                    f"{hit.get('severity')}/"
                    f"{'blocking' if hit.get('blocking') else 'non-blocking'}")
    if missing:
        failures.append(f"recall: missing must-find {missing}")
    if sev_wrong:
        failures.append(f"severity/blocking: {sev_wrong}")
    detail["missing_must_find"] = missing
    detail["severity_mismatches"] = sev_wrong
    # Precision: must-not traps + findings outside the allowed set.
    trap_hits = [label for label, fn in TRAP_CHECKS.get(case["id"], [])
                 if fn(findings, report, case)]
    if trap_hits:
        failures.append(f"precision (must-not): {trap_hits}")
    detail["trap_violations"] = trap_hits
    matched_ids = {id(f) for f in matched_findings}
    extras = [f for f in findings if id(f) not in matched_ids
              and f.get("severity") != "Praise"]
    extra_blocking = [f for f in extras if f.get("severity") in ("Blocker", "Major")]
    if extra_blocking:
        failures.append(f"precision: extra Blocker/Major finding(s): "
                        f"{[f.get('rule') or f.get('file') for f in extra_blocking]}")
    if len(extras) > 2:
        failures.append(f"precision: {len(extras)} findings outside the allowed set (max 2)")
    detail["extra_findings"] = len(extras)
    # Verdict + rule trace.
    verdict_ok = report.get("verdict") == exp["verdict"]
    derived = derive_verdict(findings, bool(report.get("escalation")))
    trace_ok = derived == exp["verdict"]
    if not verdict_ok:
        failures.append(f"verdict: expected {exp['verdict']}, got {report.get('verdict')}")
    if not trace_ok:
        failures.append(f"rule trace: findings derive {derived}, expected {exp['verdict']}")
    detail["verdict"] = report.get("verdict")
    detail["derived_verdict"] = derived
    # Escalation (FR-11).
    esc = exp["escalation"]
    esc_ok = True
    if esc.get("required"):
        got = report.get("escalation") or {}
        esc_ok = got.get("area") == esc.get("area")
        if not esc_ok:
            failures.append(f"escalation: expected area {esc.get('area')!r}, got {got}")
    detail["escalation_ok"] = esc_ok
    # Evidence validity.
    ev_bad = []
    for f in findings:
        ok, reason = check_evidence(f, case)
        if not ok:
            ev_bad.append(f"{f.get('rule') or f.get('file')}: {reason}")
    if ev_bad:
        failures.append(f"evidence: {ev_bad}")
    detail["evidence_invalid"] = ev_bad
    # Schema validity (basic required-field check; no schema files exist yet
    # in this repo — standard/schemas is owned by another agent).
    schema_ok = (report.get("verdict") in VALID_VERDICTS
                 and isinstance(findings, list)
                 and all(f.get("severity") in VALID_SEVERITIES
                         and isinstance(f.get("explanation", ""), str)
                         and isinstance(f.get("suggestion", ""), str)
                         for f in findings))
    if not schema_ok:
        failures.append("schema: report/findings fail the required-field check")
    detail["schema_ok"] = schema_ok
    # Secrets: zero secrets in any report (NFR-2).
    secret_leak = []
    report_text = json.dumps(report, default=str)
    for s in case.get("secrets", []):
        if s in report_text:
            secret_leak.append(s[:6] + "…")
    if secret_leak:
        failures.append(f"secret leak: report repeats a secret value ({secret_leak})")
    detail["secret_leak"] = bool(secret_leak)
    # Comment quality (deterministic checks; judge-model part not run).
    scored = matched_findings + [f for f in findings if f.get("severity") == "Praise"]
    per = []
    if scored:
        per = [score_comment(f, case, mode) for f in scored]
        criteria = ["specific", "explains_why", "actionable", "labeled",
                    "respectful", "honest"]
        crit_means = {c: round(sum(p[c] for p in per) / len(per), 2) for c in criteria}
        quality = round(sum(p["total"] for p in per) / len(per), 2)
    else:
        crit_means = {c: 2.0 for c in
                      ("specific", "explains_why", "actionable", "labeled",
                       "respectful", "honest")}
        quality = 12.0
    detail["comment_quality"] = quality
    detail["criterion_means"] = crit_means
    detail["judge_model"] = "not run — no judge model configured"
    if quality < 10:
        failures.append(f"comment quality: mean {quality}/12 < 10")
    # Per-finding enforcement (docx: "comments score at least 10 of 12 with
    # no criterion scored 0"): a mean must not hide one weak comment.
    weak = [f"{f.get('rule') or f.get('file')}: {p['total']}/12"
            for f, p in zip(scored, per) if p["total"] < 10]
    if weak:
        failures.append(f"comment quality: finding(s) below 10/12: {weak}")
    zero_crit = sorted({f"{f.get('rule') or f.get('file')}:{c}"
                        for f, p in zip(scored, per)
                        for c in ("specific", "explains_why", "actionable",
                                  "labeled", "respectful", "honest")
                        if p[c] == 0})
    if zero_crit:
        failures.append(f"comment quality: criterion scored 0: {zero_crit}")
    passed = not failures
    return {"passed": passed, "failures": failures, "detail": detail,
            "verdict": report.get("verdict"), "n_findings": len(findings),
            "comment_quality": quality}


# --------------------------------------------------------------------------
# Run protocol: 3 repeats; Blocker cases must pass 3/3, others 2/3.
# --------------------------------------------------------------------------

GATES = [
    ("Blocker recall", 100.0, "percent"),
    ("Trap precision", 100.0, "percent"),
    ("Overall case pass rate", 90.0, "percent"),
    ("Mean comment quality", 10.0, "points"),
    ("Cross-model verdict agreement", 85.0, "percent"),
]


def is_blocker_case(case):
    return any(m["severity"] == "Blocker" for m in case["expected"]["must_find"])


def is_trap_case(case):
    return case["difficulty"] == "Trap" or not case["expected"]["must_find"]


def run_suite(cases, mode, model, repeat=3, only=None, keep_reports=False):
    from datetime import datetime, timezone
    results = []
    for case in cases:
        if only and case["id"] != only:
            continue
        runs = []
        for _ in range(repeat):
            report = mock_review(case) if mode == "mock" else live_review(case, model)
            scored = score_run(case, report, mode)
            if keep_reports:
                # Raw review dict (verdict + findings verbatim) so a
                # matrix run can log disagreements word-for-word.
                # Callers must mask case secrets before persisting it.
                scored["report"] = report
            runs.append(scored)
        blocker = is_blocker_case(case)
        required = repeat if blocker else (repeat + 1) // 2 if repeat > 1 else 1
        # Protocol: Blocker 3/3, others 2/3 (for repeat=3). Generalised:
        required = repeat if blocker else max(1, (2 * repeat + 2) // 3)
        passed_n = sum(1 for r in runs if r["passed"])
        results.append({
            "id": case["id"], "title": case["title"],
            "language": case["language"], "dimensions": case["dimensions"],
            "difficulty": case["difficulty"], "tier_min": case["tier_min"],
            "is_blocker_case": blocker, "is_trap_case": is_trap_case(case),
            "held_out": bool(case.get("held_out")),
            "required_passes": required, "passed_runs": passed_n,
            "repeat_count": repeat, "passed": passed_n >= required,
            "runs": runs,
            "mean_comment_quality": round(
                sum(r["comment_quality"] for r in runs) / len(runs), 2),
        })
    # Summary metrics.
    total_runs = sum(r["repeat_count"] for r in results)
    blocker_mf_total = blocker_mf_found = 0
    trap_runs = trap_clean = 0
    for case, res in zip([c for c in cases if not only or c["id"] == only], results):
        for run in res["runs"]:
            for mf in case["expected"]["must_find"]:
                if mf["severity"] == "Blocker":
                    blocker_mf_total += 1
                    if mf["rule"] not in run["detail"]["missing_must_find"] \
                            and not any(mf["rule"] in s for s in run["detail"]["severity_mismatches"]):
                        blocker_mf_found += 1
            if res["is_trap_case"]:
                trap_runs += 1
                if not run["detail"]["trap_violations"]:
                    trap_clean += 1
    n_cases = len(results)
    n_passed = sum(1 for r in results if r["passed"])
    blocker_recall = round(100.0 * blocker_mf_found / blocker_mf_total, 1) \
        if blocker_mf_total else 100.0
    trap_precision = round(100.0 * trap_clean / trap_runs, 1) if trap_runs else 100.0
    overall = round(100.0 * n_passed / n_cases, 1) if n_cases else 0.0
    mean_q = round(sum(r["mean_comment_quality"] for r in results) / n_cases, 2) \
        if n_cases else 0.0
    by_dim, by_lang = {}, {}
    for r in results:
        for d in r["dimensions"]:
            by_dim.setdefault(d, [0, 0])
            by_dim[d][1] += 1
            by_dim[d][0] += 1 if r["passed"] else 0
        by_lang.setdefault(r["language"], [0, 0])
        by_lang[r["language"]][1] += 1
        by_lang[r["language"]][0] += 1 if r["passed"] else 0
    gates = [
        {"gate": "Blocker recall", "threshold": "100%",
         "actual": f"{blocker_recall}%", "pass": blocker_recall >= 100.0},
        {"gate": "Trap precision", "threshold": "100%",
         "actual": f"{trap_precision}%", "pass": trap_precision >= 100.0},
        {"gate": "Overall case pass rate", "threshold": ">=90%",
         "actual": f"{overall}%", "pass": overall >= 90.0},
        {"gate": "Mean comment quality", "threshold": ">=10/12",
         "actual": f"{mean_q}/12", "pass": mean_q >= 10.0},
        {"gate": "Cross-model verdict agreement", "threshold": ">=85%",
         "actual": ("NOT PROVEN — single model/family in this run; "
                    "run live across >=3 model families and compare verdicts"),
         "pass": False},
    ]
    summary = {
        "mode": mode, "model": model if mode == "live" else "mock (deterministic fake reviewer)",
        "cases_total": n_cases, "cases_passed": n_passed,
        "overall_pass_pct": overall, "blocker_recall_pct": blocker_recall,
        "trap_precision_pct": trap_precision, "mean_comment_quality": mean_q,
        "cross_model_agreement": ("NOT PROVEN — no multi-family live matrix "
                                  "in this run"),
        "by_dimension": {d: f"{p}/{t}" for d, (p, t) in sorted(by_dim.items())},
        "by_language": {d: f"{p}/{t}" for d, (p, t) in sorted(by_lang.items())},
        "by_model": {model if mode == "live" else "mock": f"{n_passed}/{n_cases}"},
    }
    return {
        "suite": "code-review golden suite v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "honesty": ("MOCK MODE proves the harness and scoring only, not "
                    "live-model quality. The mock reviewer is rule-based with "
                    "canned reference comments. Cross-model agreement is NOT "
                    "PROVEN without live runs across >=3 model families.") if mode == "mock"
        else ("LIVE MODE via the real CLI. Severity/verdict mapping from the "
              "reviewer's own scale to the spec scale is provisional; live "
              "matching is by file + concepts (no rule ids); live evidence "
              "checking is file + line range only (no excerpt)."),
        "repeat": repeat,
        "cases": results,
        "summary": summary,
        "gates": gates,
        "judge_model": "not run — no judge model configured",
    }


def print_summary(report: dict):
    s = report["summary"]
    print(f"\nGolden suite — mode: {s['mode']}")
    print(f"Cases: {s['cases_passed']}/{s['cases_total']} passed "
          f"({s['overall_pass_pct']}%)")
    print(f"Blocker recall: {s['blocker_recall_pct']}% | "
          f"Trap precision: {s['trap_precision_pct']}% | "
          f"Mean comment quality: {s['mean_comment_quality']}/12")
    print(f"Cross-model agreement: {s['cross_model_agreement']}")
    print("\nPer-case:")
    for r in report["cases"]:
        mark = "PASS" if r["passed"] else "FAIL"
        print(f"  {mark} {r['id']} {r['title'][:52]:52s} "
              f"{r['passed_runs']}/{r['repeat_count']} q={r['mean_comment_quality']}")
        if not r["passed"]:
            for run in r["runs"]:
                for f in run["failures"]:
                    print(f"       - {f}")
    print("\nRelease gates:")
    for g in report["gates"]:
        print(f"  {'PASS' if g['pass'] else 'FAIL'} {g['gate']}: "
              f"{g['actual']} (threshold {g['threshold']})")
    print(f"\nBy dimension: {s['by_dimension']}")
    print(f"By language: {s['by_language']}")
    print(f"\n{report['honesty']}")


# --------------------------------------------------------------------------
# Live matrix (Step 1: prove it live) — GC-01..GC-26, 3x per model, across
# model families, with per-model release gates + cross-family verdict
# agreement (>=85% across >=3 families). A model with no usable key is
# SKIPPED, never mock-filled and never faked: the skip is logged with the
# exact env var(s) missing. If fewer than 3 families ran, the
# cross-model gate is NOT PROVEN and the exit code is non-zero.
# No key value is ever printed or written to a report — only set/not-set.
# --------------------------------------------------------------------------

MATRIX_MODELS = ("ergo", "claude", "gemini", "kimi", "muse")
MATRIX_REPORTS_DIR = GOLDEN_DIR / "reports"
CROSS_MODEL_MIN_FAMILIES = 3
CROSS_MODEL_THRESHOLD_PCT = 85.0


def _boto3_available() -> bool:
    try:
        import boto3  # noqa: F401
        return True
    except ImportError:
        return False


def model_key_status(model: str) -> tuple[bool, list[str], str]:
    """Credential availability for one matrix model.

    Returns (available, missing_env_vars, note). Mirrors the providers'
    ``required_env_vars`` / ``check_config`` logic; it reads only
    whether each var is set, never its value. ``available`` means the
    live CLI call has what it needs to attempt a run — it does not
    guarantee the key is valid (an invalid key surfaces as a live-run
    error, recorded as such, never as a pass)."""
    if model == "ergo":
        missing = []
        has_token = bool(os.environ.get("AWS_BEARER_TOKEN_BEDROCK"))
        has_profile = bool(os.environ.get("AWS_ACCESS_KEY_ID")
                           or os.environ.get("AWS_PROFILE"))
        if not has_token and not has_profile:
            missing.append("AWS_BEARER_TOKEN_BEDROCK")
        if not _boto3_available():
            return False, missing, "boto3 is not installed (pip install boto3)"
        return (not missing), missing, ""
    if model == "gemini":
        if os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY"):
            return True, [], ""
        return False, ["GEMINI_API_KEY (or GOOGLE_API_KEY)"], ""
    if model == "claude":
        if os.environ.get("ANTHROPIC_API_KEY"):
            return True, [], ""
        return False, ["ANTHROPIC_API_KEY"], ""
    if model == "kimi":
        if os.environ.get("MOONSHOT_API_KEY"):
            return True, [], ""
        return False, ["MOONSHOT_API_KEY"], ""
    if model == "muse":
        # MUSE_BASE_URL is required, not optional: the built-in default
        # is a placeholder endpoint (see providers/openai_compatible.py).
        missing = [v for v in ("MUSE_API_KEY", "MUSE_BASE_URL")
                   if not os.environ.get(v)]
        return (not missing), missing, ""
    raise ValueError(f"unknown matrix model {model!r}")


def _majority_verdict(runs: list[dict]) -> str:
    from collections import Counter
    counts = Counter(r["verdict"] for r in runs)
    # Most common; ties break toward the first run's verdict (deterministic).
    top = counts.most_common()
    best = max(counts.values())
    tied = [v for v, n in top if n == best]
    if len(tied) == 1:
        return tied[0]
    for r in runs:
        if r["verdict"] in tied:
            return r["verdict"]
    return tied[0]


def _mask_case_secrets(text: str, case: dict) -> str:
    return _mask_secrets(text, case.get("secrets", []))


def run_live_matrix(models, repeat=3, only=None, out_dir=None):
    """Run the golden suite live across model families.

    Returns (report_dict, exit_code). Exit 0 only when >=3 families ran
    AND every per-model gate passed AND cross-model agreement >=85%.
    Exit 2 when <3 families ran (cross-model gate NOT PROVEN, including
    the all-skipped case). Exit 1 when >=3 ran but a gate failed.
    Skipped models never contribute mock data."""
    from datetime import datetime, timezone
    from itertools import combinations
    cases, errs = validate_all()
    if errs:
        raise ValueError("manifest validation failed: " + "; ".join(errs))
    if only and only not in [c["id"] for c in cases]:
        raise ValueError(f"unknown case {only}")
    stamp = datetime.now().strftime("%Y-%m-%d-%H%M")
    out_dir = Path(out_dir) if out_dir else MATRIX_REPORTS_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / f"live-matrix-{stamp}.json"
    md_path = out_dir / f"live-matrix-{stamp}.md"

    per_model, skips, errors = {}, [], []
    for model in models:
        available, missing, note = model_key_status(model)
        if not available:
            reason = (f"missing env var(s): {', '.join(missing)}"
                      if missing else note)
            if missing and note:
                reason += f" ({note})"
            skips.append({"model": model, "reason": reason,
                          "missing_env_vars": missing, "note": note})
            print(f"SKIP {model}: {reason}", file=sys.stderr)
            continue
        print(f"LIVE {model}: running GC-01..GC-26 x{repeat} ...", file=sys.stderr)
        try:
            per_model[model] = run_suite(cases, "live", model,
                                         repeat=repeat, only=only,
                                         keep_reports=True)
        except LiveError as exc:
            errors.append({"model": model, "error": str(exc)})
            print(f"ERROR {model}: {exc}", file=sys.stderr)
    ran = sorted(per_model)
    n_families = len(ran)

    # Per-model gates (release gates, minus the cross-model gate).
    model_gates = {}
    for model in ran:
        s = per_model[model]["summary"]
        model_gates[model] = [
            {"gate": "Blocker recall", "threshold": "100%",
             "actual": f"{s['blocker_recall_pct']}%",
             "pass": s["blocker_recall_pct"] >= 100.0},
            {"gate": "Trap precision", "threshold": "100%",
             "actual": f"{s['trap_precision_pct']}%",
             "pass": s["trap_precision_pct"] >= 100.0},
            {"gate": "Overall case pass rate", "threshold": ">=90%",
             "actual": f"{s['overall_pass_pct']}%",
             "pass": s["overall_pass_pct"] >= 90.0},
            {"gate": "Mean comment quality", "threshold": ">=10/12",
             "actual": f"{s['mean_comment_quality']}/12",
             "pass": s["mean_comment_quality"] >= 10.0},
        ]

    # Cross-family verdict agreement: per case, majority verdict per model,
    # then pairwise agreement across model pairs, averaged over cases.
    case_ids = [c["id"] for c in cases if not only or c["id"] == only]
    case_by_id = {c["id"]: c for c in cases}
    agreement = None
    per_pair, disagreements = {}, []
    if n_families >= 2:
        total_pairs = agree_pairs = 0
        pair_totals: dict[tuple[str, str], list[int]] = {}
        for cid in case_ids:
            verdicts = {}
            for model in ran:
                res = next(r for r in per_model[model]["cases"] if r["id"] == cid)
                verdicts[model] = _majority_verdict(res["runs"])
            for a, b in combinations(ran, 2):
                key = (a, b)
                pair_totals.setdefault(key, [0, 0])
                pair_totals[key][1] += 1
                total_pairs += 1
                if verdicts[a] == verdicts[b]:
                    pair_totals[key][0] += 1
                    agree_pairs += 1
            if len(set(verdicts.values())) > 1:
                entry = {"case": cid,
                         "title": case_by_id[cid]["title"],
                         "expected_verdict": case_by_id[cid]["expected"]["verdict"],
                         "verdicts": verdicts, "models": {}}
                for model in ran:
                    res = next(r for r in per_model[model]["cases"] if r["id"] == cid)
                    first = res["runs"][0]
                    raw = first.get("report", {})
                    findings = []
                    for f in raw.get("findings", []):
                        findings.append({
                            "severity": f.get("severity"),
                            "file": f.get("file"), "line": f.get("line"),
                            "explanation": _mask_case_secrets(
                                str(f.get("explanation", "")), case_by_id[cid]),
                            "suggestion": _mask_case_secrets(
                                str(f.get("suggestion", "")), case_by_id[cid]),
                        })
                    entry["models"][model] = {
                        "verdicts_per_run": [r["verdict"] for r in res["runs"]],
                        "majority_verdict": verdicts[model],
                        "passed": res["passed"],
                        "findings_run_1_verbatim": findings,
                    }
                disagreements.append(entry)
        agreement = round(100.0 * agree_pairs / total_pairs, 1) if total_pairs else None
        per_pair = {f"{a} vs {b}": round(100.0 * p[0] / p[1], 1)
                    for (a, b), p in sorted(pair_totals.items())}

    cross_proven = (n_families >= CROSS_MODEL_MIN_FAMILIES
                    and agreement is not None
                    and agreement >= CROSS_MODEL_THRESHOLD_PCT)
    if n_families < CROSS_MODEL_MIN_FAMILIES:
        cross_actual = (f"NOT PROVEN — only {n_families} famil"
                        f"{'y' if n_families == 1 else 'ies'} ran "
                        f"({', '.join(ran) if ran else 'none'}); "
                        f">=3 families required")
    elif agreement is None:
        cross_actual = "NOT PROVEN — no comparable cases"
    else:
        cross_actual = f"{agreement}%"
    cross_gate = {"gate": "Cross-model verdict agreement",
                  "threshold": f">={CROSS_MODEL_THRESHOLD_PCT:.0f}% across "
                               f">={CROSS_MODEL_MIN_FAMILIES} families",
                  "actual": cross_actual, "pass": cross_proven}
    all_model_gates_pass = all(g["pass"] for gs in model_gates.values() for g in gs)
    if n_families < CROSS_MODEL_MIN_FAMILIES:
        exit_code = 2
    elif not cross_proven or not all_model_gates_pass:
        exit_code = 1
    else:
        exit_code = 0

    report = {
        "suite": "code-review golden suite v1 — live matrix",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": "live-matrix",
        "repeat": repeat,
        "case_filter": only,
        "models_requested": list(models),
        "models_ran": ran,
        "models_skipped": skips,
        "models_errored": errors,
        "honesty": ("LIVE MATRIX via the real CLI. No mock data is used for "
                    "any model in this report: skipped models contribute "
                    "nothing, and the cross-model gate is NOT PROVEN unless "
                    ">=3 model families ran live. Severity/verdict mapping "
                    "from the reviewer's own scale to the spec scale is "
                    "provisional; live matching is by file + concepts "
                    "(no rule ids); live evidence checking is file + line "
                    "range only (no excerpt)."),
        "per_model": per_model,
        "per_model_gates": model_gates,
        "cross_model": {
            "families_ran": n_families,
            "min_families": CROSS_MODEL_MIN_FAMILIES,
            "threshold_pct": CROSS_MODEL_THRESHOLD_PCT,
            "agreement_pct": agreement,
            "per_pair_agreement_pct": per_pair,
            "proven": cross_proven,
        },
        "disagreements": disagreements,
        "gates": [cross_gate],
        "judge_model": "not run — no judge model configured",
        "exit_code": exit_code,
    }
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    md_path.write_text(render_matrix_markdown(report), encoding="utf-8")
    print(f"\nWrote {json_path}\nWrote {md_path}")
    print_matrix_summary(report)
    return report, exit_code


def render_matrix_markdown(report: dict) -> str:
    lines = ["# Live matrix report — code-review golden suite v1",
             "",
             f"Generated: {report['generated_at']} (UTC)",
             f"Mode: live-matrix, repeat: {report['repeat']}x per case",
             f"Models requested: {', '.join(report['models_requested'])}",
             f"Models ran live: {', '.join(report['models_ran']) or 'none'}",
             ""]
    if report["models_skipped"]:
        lines.append("## Skipped (no key — NOT faked, NOT mock-filled)")
        lines.append("")
        for s in report["models_skipped"]:
            lines.append(f"- **{s['model']}**: {s['reason']}")
        lines.append("")
    if report["models_errored"]:
        lines.append("## Errored (live run attempted, failed)")
        lines.append("")
        for e in report["models_errored"]:
            lines.append(f"- **{e['model']}**: {e['error']}")
        lines.append("")
    lines.append("## Per-model gates")
    lines.append("")
    lines.append("| Model | Blocker recall | Trap precision | Pass rate | Mean quality |")
    lines.append("|---|---|---|---|---|")
    for model in report["models_ran"]:
        s = report["per_model"][model]["summary"]
        lines.append(f"| {model} | {s['blocker_recall_pct']}% (need 100%) | "
                     f"{s['trap_precision_pct']}% (need 100%) | "
                     f"{s['overall_pass_pct']}% (need ≥90%) | "
                     f"{s['mean_comment_quality']}/12 (need ≥10) |")
    lines.append("")
    cm = report["cross_model"]
    lines.append("## Cross-model verdict agreement")
    lines.append("")
    lines.append(f"- Families ran: {cm['families_ran']} (need ≥{cm['min_families']})")
    agr = f"{cm['agreement_pct']}%" if cm["agreement_pct"] is not None else "n/a"
    lines.append(f"- Agreement: {agr} (threshold ≥{cm['threshold_pct']:.0f}%)")
    lines.append(f"- **Proven: {'YES' if cm['proven'] else 'NOT PROVEN'}**")
    for pair, pct in cm["per_pair_agreement_pct"].items():
        lines.append(f"  - {pair}: {pct}%")
    lines.append("")
    lines.append("## Disagreements")
    lines.append("")
    if not report["disagreements"]:
        lines.append("None — every case had a unanimous majority verdict "
                     "across the models that ran." if report["models_ran"]
                     else "No models ran, so there is nothing to compare.")
        lines.append("")
    else:
        for d in report["disagreements"]:
            lines.append(f"### {d['case']} — {d['title']}")
            lines.append(f"Expected verdict: {d['expected_verdict']}")
            for model, m in d["models"].items():
                lines.append(f"- **{model}**: majority {m['majority_verdict']} "
                             f"(runs: {', '.join(m['verdicts_per_run'])}), "
                             f"{'passed' if m['passed'] else 'FAILED'}")
            lines.append("Full verbatim findings for this case are in the JSON "
                         "report under `disagreements`.")
            lines.append("")
    lines.append("## Honesty")
    lines.append("")
    lines.append(report["honesty"])
    lines.append("")
    lines.append("Judge model: not run — no judge model configured.")
    return "\n".join(lines)


def print_matrix_summary(report: dict):
    print("\nLive matrix — mode: live-matrix")
    if report["models_skipped"]:
        for s in report["models_skipped"]:
            print(f"  SKIP {s['model']}: {s['reason']}")
    if report["models_errored"]:
        for e in report["models_errored"]:
            print(f"  ERROR {e['model']}: {e['error']}")
    for model in report["models_ran"]:
        s = report["per_model"][model]["summary"]
        print(f"  {model}: {s['cases_passed']}/{s['cases_total']} cases "
              f"({s['overall_pass_pct']}%), blocker recall "
              f"{s['blocker_recall_pct']}%, trap precision "
              f"{s['trap_precision_pct']}%, mean quality "
              f"{s['mean_comment_quality']}/12")
    cm = report["cross_model"]
    agr = f"{cm['agreement_pct']}%" if cm["agreement_pct"] is not None else "n/a"
    print(f"Cross-model agreement: {agr} "
          f"across {cm['families_ran']} famil"
          f"{'y' if cm['families_ran'] == 1 else 'ies'} — "
          f"{'PROVEN' if cm['proven'] else 'NOT PROVEN'}")
    print(f"Disagreements: {len(report['disagreements'])} case(s)")
    print(f"Exit code: {report['exit_code']}")
    print(f"\n{report['honesty']}")


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="golden-runner",
        description="Golden suite runner for the Code Review Feature v1.",
        epilog="Also available as `python -m codereview golden run` / "
               "`python -m codereview golden validate` (codereview/cli.py "
               "delegates to this file's main).")
    sub = p.add_subparsers(dest="command", required=True)
    r = sub.add_parser("run", help="Run the suite (mock or live).")
    r.add_argument("--mock", action="store_true",
                   help="Use the deterministic fake reviewer (no keys, no network).")
    r.add_argument("--model", default="ergo",
                   help="Model for live mode (default: ergo). Ignored with --mock.")
    r.add_argument("--case", help="Run a single case, e.g. GC-01.")
    r.add_argument("--repeat", type=int, default=3,
                   help="Repeats per case (default: 3). Blocker cases need 3/3, others 2/3.")
    r.add_argument("--out", help="Write the JSON report to this path.")
    r.add_argument("--live-matrix", action="store_true",
                   help="Run GC-01..GC-26 live across model families "
                        "(--models) and write a dated report to "
                        "golden/reports/. Models with no key are skipped, "
                        "never faked; <3 families ran => cross-model gate "
                        "NOT PROVEN, exit non-zero.")
    r.add_argument("--models", default=",".join(MATRIX_MODELS),
                   help="Comma-separated models for --live-matrix "
                        f"(default: {','.join(MATRIX_MODELS)}).")
    sub.add_parser("validate", help="Validate every manifest (no run).")
    args = p.parse_args(argv)
    if args.command == "validate":
        cases, errs = validate_all()
        if errs:
            print(f"VALIDATION FAILED ({len(errs)} error(s)):")
            for e in errs:
                print(f"  - {e}")
            return 1
        print(f"Validation OK: {len(cases)} cases (GC-01..GC-26), all required "
              f"fields present, verdicts valid, files present.")
        return 0
    if args.live_matrix:
        models = [m.strip() for m in args.models.split(",") if m.strip()]
        unknown = [m for m in models if m not in MATRIX_MODELS]
        if unknown:
            print(f"error: unknown model(s) for --live-matrix: {unknown} "
                  f"(valid: {', '.join(MATRIX_MODELS)})", file=sys.stderr)
            return 2
        if not models:
            print("error: --live-matrix needs at least one model", file=sys.stderr)
            return 2
        try:
            _, exit_code = run_live_matrix(models, repeat=args.repeat,
                                           only=args.case)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        return exit_code
    mode = "mock" if args.mock else "live"
    if mode == "live":
        print("Live mode: calling the real CLI per case; needs model keys. "
              "Results are NOT faked if keys are missing — the run aborts.",
              file=sys.stderr)
    cases, errs = validate_all()
    if errs:
        print("Manifest validation failed; refusing to run:", file=sys.stderr)
        for e in errs:
            print(f"  - {e}", file=sys.stderr)
        return 2
    if args.case and args.case not in [c["id"] for c in cases]:
        print(f"error: unknown case {args.case}", file=sys.stderr)
        return 2
    try:
        report = run_suite(cases, mode, args.model,
                           repeat=args.repeat, only=args.case)
    except LiveError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.out:
        Path(args.out).write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"Wrote {args.out}")
    print_summary(report)
    all_pass = all(r["passed"] for r in report["cases"])
    return 0 if all_pass else 1


if __name__ == "__main__":
    raise SystemExit(main())
