"""Non-negotiable security guardrails enforced across all PurpleGuard engines."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import ipaddress
import json
from pathlib import Path
import subprocess
import tempfile
from typing import Any, Iterable, Mapping
from urllib.parse import urlparse


class GuardrailViolation(Exception):
    """Raised when an invocation violates a PurpleGuard safety invariant (exit code 2)."""


_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}
_PROD_ENV_KEYS = ("ENV", "ENVIRONMENT", "APP_ENV", "NODE_ENV", "FLASK_ENV", "DJANGO_ENV", "RAILS_ENV")
_PROD_ENV_VALUES = {"prod", "production", "live", "prd"}
_SECRET_FP_DOMAIN = "purpleguard-secret-fp-v1"
MAX_SCOPE_VALID_HOURS = 168  # 7 days maximum scope validity window
_SSH_SIG_NAMESPACE = "purpleguard-scope"


def scope_key_fingerprint(key_hex: str) -> str:
    """Return a non-secret key identity fingerprint (sha256:<16-hex>) for an HMAC signing key."""
    key_bytes = bytes.fromhex(key_hex)
    return f"sha256:{hashlib.sha256(key_bytes).hexdigest()[:16]}"


def ssh_key_fingerprint(key_path: Path) -> str:
    """Return the SHA256 fingerprint of an SSH key via `ssh-keygen -lf`."""
    proc = subprocess.run(
        ["ssh-keygen", "-lf", str(key_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise GuardrailViolation(f"Failed to read SSH key fingerprint from {key_path}: {proc.stderr.strip()}")
    parts = proc.stdout.strip().split()
    return parts[1] if len(parts) >= 2 else f"ssh:{key_path.name}"


def sign_pentest_scope_ssh(scope: dict[str, Any], private_key_path: Path) -> str:
    """Sign canonical pentest scope bytes using an asymmetric SSH key (`ssh-keygen -Y sign`)."""
    if not private_key_path.is_file():
        raise GuardrailViolation(f"SSH private key not found: {private_key_path}")
    payload = canonical_scope_payload(scope)
    with tempfile.TemporaryDirectory() as tmp:
        payload_file = Path(tmp) / "scope.payload"
        payload_file.write_bytes(payload)
        proc = subprocess.run(
            [
                "ssh-keygen",
                "-Y",
                "sign",
                "-f",
                str(private_key_path),
                "-n",
                _SSH_SIG_NAMESPACE,
                str(payload_file),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise GuardrailViolation(f"SSH scope signing failed: {proc.stderr.strip() or proc.stdout.strip()}")
        sig_file = Path(f"{payload_file}.sig")
        if not sig_file.is_file():
            raise GuardrailViolation("ssh-keygen did not produce a .sig output file.")
        return sig_file.read_text(encoding="utf-8")


def verify_pentest_scope_ssh(scope: dict[str, Any], allowed_signers_path: Path) -> None:
    """Verify an asymmetric SSH-signed pentest scope against an OpenSSH allowed_signers file."""
    if not allowed_signers_path.is_file():
        raise GuardrailViolation(f"SSH allowed_signers file not found: {allowed_signers_path}")
    payload = canonical_scope_payload(scope)
    signer = str(scope["signer"])
    sig_text = str(scope["signature"])
    with tempfile.TemporaryDirectory() as tmp:
        sig_file = Path(tmp) / "scope.sig"
        sig_file.write_text(sig_text, encoding="utf-8")
        proc = subprocess.run(
            [
                "ssh-keygen",
                "-Y",
                "verify",
                "-f",
                str(allowed_signers_path),
                "-I",
                signer,
                "-n",
                _SSH_SIG_NAMESPACE,
                "-s",
                str(sig_file),
            ],
            input=payload,
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            err = proc.stderr.decode("utf-8", errors="ignore").strip()
            raise GuardrailViolation(f"Pentest SSH scope signature verification failed: {err}")


def redact_secret(value: str) -> str:
    """Return a strictly redacted representation of a secret value.

    Never returns the full secret under any circumstances.
    """
    cleaned = value.strip()
    if len(cleaned) <= 8:
        return "****"
    if len(cleaned) <= 16:
        return f"{cleaned[:2]}****{cleaned[-2:]}"
    return f"{cleaned[:4]}****...****{cleaned[-4:]}"


def scrub_text(text: str, raw_secrets: Iterable[str]) -> str:
    """Replace any occurrence of raw secret values in text with redacted masks."""
    result = text
    for secret in raw_secrets:
        if secret and secret in result:
            result = result.replace(secret, redact_secret(secret))
    return result


def hash_secret_fingerprint(rule_id: str, rel_path: str, raw_secret: str) -> str:
    """Produce a deterministic, non-reversible fingerprint for a secret finding."""
    normalized_path = rel_path.replace("\\", "/")
    digest = hashlib.sha256(
        f"{_SECRET_FP_DOMAIN}|{rule_id}|{normalized_path}|{raw_secret}".encode("utf-8")
    ).hexdigest()[:32]
    return f"sha256:{digest}"


def validate_dast_target(url: str, allow_remote: bool = False) -> None:
    """Enforce REQ-GRD-007: DAST targets localhost only by default."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise GuardrailViolation(f"Invalid DAST target URL: {url!r}")

    host = parsed.hostname.lower()
    is_loopback = host in _LOOPBACK_HOSTS
    if not is_loopback:
        try:
            is_loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            is_loopback = False

    if not is_loopback and not allow_remote:
        raise GuardrailViolation(
            f"DAST blocked non-localhost target '{host}'. "
            "DAST is localhost-only by default; explicit allowlist configuration is required for remote targets."
        )


def validate_iast_environment(env: Mapping[str, str], opt_in_flag: bool = False) -> None:
    """Enforce REQ-GRD-008: IAST runs only in test environments, never production."""
    if not opt_in_flag and env.get("PURPLEGUARD_IAST_TEST_MODE", "").lower() != "true":
        raise GuardrailViolation(
            "IAST requires explicit test-mode opt-in (PURPLEGUARD_IAST_TEST_MODE=true or --iast-test-mode)."
        )

    for key in _PROD_ENV_KEYS:
        val = env.get(key, "").strip().lower()
        if val in _PROD_ENV_VALUES:
            raise GuardrailViolation(
                f"IAST refused to activate: production environment indicator detected ({key}={env.get(key)!r})."
            )


def canonical_scope_payload(scope: dict[str, Any]) -> bytes:
    """Canonical JSON encoding of a pentest scope excluding the signature field."""
    unsigned = {k: v for k, v in scope.items() if k != "signature"}
    return json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_pentest_scope(scope: dict[str, Any], key_hex: str) -> str:
    """Compute an HMAC-SHA256 hex signature for a pentest scope document."""
    key_bytes = bytes.fromhex(key_hex)
    return hmac.new(key_bytes, canonical_scope_payload(scope), hashlib.sha256).hexdigest()


def validate_pentest_scope(
    scope_path: Path | None,
    key_hex: str | None = None,
    now: datetime | None = None,
    expected_key_id: str | None = None,
    allowed_signers_path: Path | None = None,
) -> dict[str, Any]:
    """Enforce REQ-GRD-005: Pentest requires a valid, unexpired, cryptographically signed scope file."""
    if scope_path is None:
        raise GuardrailViolation("Pentest requires a signed scope file (--pentest-scope).")
    if not scope_path.exists():
        raise GuardrailViolation(f"Pentest scope file not found: {scope_path}")

    try:
        scope = json.loads(scope_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise GuardrailViolation(f"Invalid pentest scope file: {exc}") from exc

    required_fields = ("targets", "allowed_methods", "expires_at", "signer", "signature")
    missing = [f for f in required_fields if not scope.get(f)]
    if missing:
        raise GuardrailViolation(
            f"Pentest scope file missing required fields: {', '.join(missing)}"
        )

    alg = str(scope.get("signature_alg", "HMAC-SHA256")).upper()
    if alg == "SSH-ED25519":
        if allowed_signers_path is None:
            raise GuardrailViolation(
                "SSH-signed pentest scope requires an allowed_signers file (--allowed-signers or PURPLEGUARD_ALLOWED_SIGNERS)."
            )
        verify_pentest_scope_ssh(scope, allowed_signers_path)
        scope_key_id = scope.get("key_id")
        if expected_key_id is not None and scope_key_id != expected_key_id:
            raise GuardrailViolation(
                f"Pentest scope key_id mismatch: expected {expected_key_id!r}, got {scope_key_id!r}."
            )
    else:
        if not key_hex:
            raise GuardrailViolation(
                "Pentest scope verification key is required (--pentest-key or PURPLEGUARD_SCOPE_KEY)."
            )

        try:
            expected_sig = sign_pentest_scope(scope, key_hex)
            actual_key_fp = scope_key_fingerprint(key_hex)
        except ValueError as exc:
            raise GuardrailViolation(f"Invalid pentest verification key: {exc}") from exc

        provided_sig = str(scope["signature"])
        if not hmac.compare_digest(expected_sig, provided_sig):
            raise GuardrailViolation("Pentest scope signature verification failed.")

        scope_key_id = scope.get("key_id")
        if expected_key_id is not None and scope_key_id != expected_key_id:
            raise GuardrailViolation(
                f"Pentest scope key_id mismatch: expected {expected_key_id!r}, got {scope_key_id!r}."
            )
        if isinstance(scope_key_id, str) and scope_key_id.startswith("sha256:"):
            if not hmac.compare_digest(scope_key_id, actual_key_fp):
                raise GuardrailViolation("Pentest scope key_id does not match the verification key fingerprint.")

    try:
        expires_at = datetime.fromisoformat(str(scope["expires_at"]).replace("Z", "+00:00"))
    except ValueError as exc:
        raise GuardrailViolation(f"Invalid expires_at timestamp in scope file: {exc}") from exc

    current_time = now or datetime.now(timezone.utc)
    if expires_at <= current_time:
        raise GuardrailViolation(f"Pentest scope file expired at {scope['expires_at']}.")

    max_window = timedelta(hours=MAX_SCOPE_VALID_HOURS)
    if scope.get("issued_at"):
        try:
            issued_at = datetime.fromisoformat(str(scope["issued_at"]).replace("Z", "+00:00"))
        except ValueError as exc:
            raise GuardrailViolation(f"Invalid issued_at timestamp in scope file: {exc}") from exc
        if expires_at - issued_at > max_window:
            raise GuardrailViolation(
                f"Pentest scope validity exceeds maximum allowed {MAX_SCOPE_VALID_HOURS} hours."
            )
    if expires_at - current_time > max_window:
        raise GuardrailViolation(
            f"Pentest scope expiry is more than {MAX_SCOPE_VALID_HOURS} hours in the future."
        )

    return dict(scope)
