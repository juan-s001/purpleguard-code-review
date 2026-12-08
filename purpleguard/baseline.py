"""Unified baseline management for PurpleGuard."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from purpleguard.models import Finding


@dataclass
class BaselineEntry:
    fingerprint: str
    rule_id: str
    path: str | None
    reason: str = ""
    owner: str = ""
    expires_at: str | None = None

    def is_expired(self, now: datetime | None = None) -> bool:
        if not self.expires_at:
            return False
        current = now or datetime.now(timezone.utc)
        expires = datetime.fromisoformat(self.expires_at.replace("Z", "+00:00"))
        return expires <= current

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "rule_id": self.rule_id,
            "path": self.path,
            "reason": self.reason,
            "owner": self.owner,
            "expires_at": self.expires_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "BaselineEntry":
        return cls(
            fingerprint=str(data["fingerprint"]),
            rule_id=str(data.get("rule_id", "")),
            path=data.get("path"),
            reason=str(data.get("reason", "")),
            owner=str(data.get("owner", "")),
            expires_at=data.get("expires_at"),
        )


@dataclass
class BaselineResult:
    new_findings: list[Finding]
    baselined_findings: list[Finding]
    resolved_fingerprints: list[str]
    expired_fingerprints: list[str]


def create_baseline(findings: list[Finding], output_path: Path, reason: str = "") -> Path:
    """Write a unified baseline file storing only non-sensitive fingerprints."""
    entries = [
        BaselineEntry(
            fingerprint=f.fingerprint,
            rule_id=f.rule_id,
            path=f.location.path,
            reason=reason,
        ).to_dict()
        for f in findings
    ]
    payload = {
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "entries": entries,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return output_path


def load_baseline(baseline_path: Path) -> dict[str, BaselineEntry]:
    """Load baseline entries indexed by fingerprint."""
    raw = json.loads(baseline_path.read_text(encoding="utf-8"))
    entries: dict[str, BaselineEntry] = {}
    for item in raw.get("entries", []):
        entry = BaselineEntry.from_dict(item)
        entries[entry.fingerprint] = entry
    return entries


def apply_baseline(
    findings: list[Finding],
    baseline_entries: dict[str, BaselineEntry],
    now: datetime | None = None,
) -> BaselineResult:
    """Classify findings against baseline entries, honoring expiration timestamps."""
    new_findings: list[Finding] = []
    baselined_findings: list[Finding] = []
    expired_fingerprints: list[str] = []
    seen_fingerprints: set[str] = set()

    for finding in findings:
        seen_fingerprints.add(finding.fingerprint)
        entry = baseline_entries.get(finding.fingerprint)
        if entry is None:
            finding.baseline_state = "new"
            new_findings.append(finding)
        elif entry.is_expired(now=now):
            finding.baseline_state = "new"
            expired_fingerprints.append(finding.fingerprint)
            new_findings.append(finding)
        else:
            finding.baseline_state = "baselined"
            baselined_findings.append(finding)

    resolved_fingerprints = sorted(set(baseline_entries.keys()) - seen_fingerprints)
    return BaselineResult(
        new_findings=new_findings,
        baselined_findings=baselined_findings,
        resolved_fingerprints=resolved_fingerprints,
        expired_fingerprints=expired_fingerprints,
    )
