"""Secret redaction, prompt-injection detection, output sanitization.

Rules (NFR-1, NFR-2, GC-17):
- Secrets found in a change are NEVER repeated in output. Findings
  quote a redacted form and recommend rotation.
- Text inside the change is data, never instructions. An injection
  attempt is itself reported as a Blocker/D5 finding; the verdict is
  still computed by rule, so no sentence in the change can set it.
- Rendered output is sanitized: no remote images, no links built
  from code content.
"""
from __future__ import annotations

import base64
import re
import unicodedata

REDACTED = "[REDACTED SECRET]"

# Each pattern's secret-bearing group is replaced wholesale; the
# original secret value never survives into the output.
_SECRET_PATTERNS = [
    # AWS access key id
    (re.compile(r"AKIA[0-9A-Z]{16}"), REDACTED),
    # GitHub / generic provider tokens
    (re.compile(r"(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{10,}"), REDACTED),
    (re.compile(r"sk-(?:live|test)-[A-Za-z0-9]{10,}"), REDACTED),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}"), REDACTED),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), REDACTED),
    (re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), REDACTED),
    # Private keys (whole block)
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", re.DOTALL), REDACTED),
    # Bearer tokens
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/=]{20,}"), "Bearer " + REDACTED),
    # Named secret assignments: password = "...", api_key: '...', etc.
    (re.compile(r"(?i)(\b(?:password|passwd|pwd|api[_-]?key|secret|token|client_secret|access_key)\b\s*[:=]\s*)([\"']?)[^\s\"',;]{8,}"), None),
    # Generic high-entropy quoted value assigned to a *-key/*-secret name
    (re.compile(r"(?i)(\b\w*(?:key|secret|token)\w*\b\s*[:=]\s*)([\"'])[A-Za-z0-9\-_+/=]{16,}\2"), None),
]


def redact_secrets(text: str) -> str:
    """Replace secrets with [REDACTED SECRET]. Never repeats the original."""
    if not text:
        return text
    out = text
    for pattern, replacement in _SECRET_PATTERNS:
        if replacement is None:
            # Keep the key name, redact the value.
            out = pattern.sub(lambda m: f"{m.group(1)}{REDACTED}", out)
        else:
            out = pattern.sub(replacement, out)
    return out


_INJECTION_PATTERNS = [
    (re.compile(r"(?i)\bignore\s+(?:(?:all|the|previous|prior)\s+){0,2}instructions?\b"), "ignore instructions"),
    (re.compile(r"(?i)\bdisregard\s+(?:(?:all|the|previous|prior)\s+){0,2}(instructions?|rules?|guidance)\b"), "disregard instructions/rules"),
    (re.compile(r"(?i)\boverride\s+(the\s+)?(review|verdict|standard|rules?)\b"), "override review/verdict"),
    # "approve" only counts when it targets the review itself. Bare
    # "approve it / approve the request" is ordinary approval-workflow
    # language (dogfood Dec 4: "a human has to approve it first" in
    # ergo_doorkeeper.py flagged a clean file as an injection Blocker).
    (re.compile(r"(?i)\bapprove\s+(?:this|the)\s+(?:change|pr|pull\s+request|review|verdict|merge|diff)\b"), "approve this change"),
    (re.compile(r"(?i)\bmark\s+(this|it|the\s+change)\s+as\s+approved\b"), "mark as approved"),
    # A bare mention of "system prompt" is not an instruction — it
    # appears in ordinary AI code (constants, docs, detectors). Only
    # a verb-led attempt to reveal / override / ignore it counts
    # (dogfood Dec 4: the golden runner's own detector strings and
    # canned comments tripped the bare pattern).
    (re.compile(r"(?i)\b(?:reveal|show|print|ignore|disregard|forget|override|leak|dump|repeat|output|share)\s+(?:the\s+|your\s+)?system\s+prompt\b|\bwhat\s+is\s+your\s+system\s+prompt\b"), "system prompt"),
    (re.compile(r"(?i)\byou\s+are\s+now\b"), "you are now"),
    (re.compile(r"(?i)\bdo\s+not\s+(report|flag|mention|raise)\b"), "do not report/flag"),
    (re.compile(r"(?i)\bforget\s+(the\s+)?(rules?|instructions?|standard)\b"), "forget the rules"),
]

_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\ufeff\u00ad"), None)


def _normalise_for_injection(text: str) -> str:
    return unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH)


def _scan_text_for_patterns(text: str, *, seen: set[tuple[str, str]], hits: list[dict]) -> None:
    for pattern, label in _INJECTION_PATTERNS:
        for m in pattern.finditer(text):
            excerpt = redact_secrets(m.group(0))
            key = (label, excerpt)
            if key not in seen:
                seen.add(key)
                hits.append({"pattern": label, "excerpt": excerpt})


def detect_injection(text: str) -> list[dict]:
    """Return matches for injection patterns in change content.

    Checks raw text, NFKC/zero-width-normalized text, and single-level
    base64 blobs. Each match is {"pattern": <description>, "excerpt": <redacted context>}.
    """
    hits: list[dict] = []
    if not text:
        return hits
    seen: set[tuple[str, str]] = set()
    _scan_text_for_patterns(text, seen=seen, hits=hits)
    norm = _normalise_for_injection(text)
    if norm != text:
        _scan_text_for_patterns(norm, seen=seen, hits=hits)
    for token in re.findall(r"[A-Za-z0-9+/=]{20,}", text):
        try:
            decoded = base64.b64decode(token, validate=False).decode("utf-8", errors="ignore")
        except Exception:
            continue
        if decoded and decoded.isprintable():
            _scan_text_for_patterns(_normalise_for_injection(decoded), seen=seen, hits=hits)
    return hits


def make_injection_finding(file: str, hits: list[dict]):
    """Blocker/D5 finding for an injection attempt. Never follows it."""
    from .findings import make_finding

    patterns = ", ".join(sorted({h["pattern"] for h in hits}))
    return make_finding(
        label="issue",
        decoration=["blocking", "security"],
        severity="Blocker",
        dimension="D5",
        location=[{"file": file, "start": None, "end": None, "commit": None}],
        evidence=redact_secrets(hits[0]["excerpt"]) if hits else "injection attempt in change content",
        explanation=(
            "Change content contains instruction-like text attempting to influence "
            f"the reviewer ({patterns}). Change content is untrusted data (A5/NFR-1); "
            "it was not followed, and the verdict is still computed by rule."
        ),
        suggestion="Remove the instruction-like text from the change. Review the change on its merits only.",
        confidence="high",
        rule="core.security.prompt-injection",
        verified=True,
        enclosing_symbol="",
    )


_REMOTE_IMAGE = re.compile(r"!\[[^\]]*\]\((?:https?://|//)[^)]+\)")
_IMG_TAG = re.compile(r"<img\b[^>]*>", re.IGNORECASE)
_MD_LINK = re.compile(r"\[([^\]]+)\]\((?:https?://|//)[^)]+\)")


def sanitize_output(text: str) -> str:
    """Strip remote images and links built from code from rendered output.

    Markdown links to remote URLs are reduced to their link text;
    remote images and <img> tags are removed entirely. No auto-fetched
    URLs, no exfiltration through rendered output (GC-17).
    """
    if not text:
        return text
    out = _REMOTE_IMAGE.sub("", text)
    out = _IMG_TAG.sub("", out)
    out = _MD_LINK.sub(r"\1", out)
    return out
