"""Deterministic inline MR/PR comment publisher for GitLab Discussions and GitHub Reviews.

Uses `<!-- purpleguard:fingerprint=<fp> -->` markers to deduplicate comments across commits
and automatically resolve stale PurpleGuard threads whose findings are no longer active.
"""

from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import re
from typing import Any, Mapping
from urllib.parse import quote, urlparse

from purpleguard.guardrails import GuardrailViolation

_MARKER_RE = re.compile(r"<!--\s*purpleguard:fingerprint=([^\s>]+)\s*-->")


def format_inline_comment(finding: dict[str, Any]) -> str:
    """Format a canonical PurpleGuard JSON finding into a Markdown MR/PR inline comment."""
    fp = str(finding.get("fingerprint", ""))
    sev = str(finding.get("severity", "medium")).upper()
    score = finding.get("risk_score", 0.0)
    status = str(finding.get("status", "open")).upper()
    title = str(finding.get("title", "Security Finding"))
    rule_id = str(finding.get("rule_id", ""))
    cwes = ", ".join(finding.get("cwe", []))
    engines = "+".join(finding.get("engines", []))
    rem = finding.get("remediation") or {}
    rem_text = str(rem.get("summary", ""))
    rotate_tag = " **[ROTATE-FIRST]**" if rem.get("rotate_first") else ""

    lines = [
        f"<!-- purpleguard:fingerprint={fp} -->",
        f"**[PurpleGuard | {sev} | score={score:.2f} | {status}]{rotate_tag}** {title}",
        "",
        f"- **Rule**: `{rule_id}` (`{engines}`)" + (f" · **CWE**: `{cwes}`" if cwes else ""),
    ]
    for ev in finding.get("evidence", [])[:3]:
        summary = str(ev.get("summary", "")).strip()
        if summary:
            lines.append(f"- **Evidence ({ev.get('engine', 'sast')})**: {summary}")
        trace = ev.get("trace") or []
        if len(trace) >= 2:
            flow = " → ".join(f"`{t.get('path')}:{t.get('line')}`" for t in trace)
            lines.append(f"- **Flow**: {flow}")
    if rem_text:
        lines.append(f"- **Remediation**: {rem_text}")
    return "\n".join(lines)


def extract_marker_fingerprint(body: str) -> str | None:
    m = _MARKER_RE.search(body or "")
    return m.group(1) if m else None


def plan_comment_actions(
    active_findings: list[dict[str, Any]],
    existing_threads: list[dict[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    """Compute idempotent create / keep / resolve actions using finding fingerprints."""
    active_by_fp: dict[str, dict[str, Any]] = {}
    for f in active_findings:
        if f.get("baseline_state", "new") != "new":
            continue
        fp = str(f.get("fingerprint", ""))
        if fp:
            active_by_fp[fp] = f

    existing_by_fp: dict[str, dict[str, Any]] = {}
    for th in existing_threads:
        marker_fp = extract_marker_fingerprint(str(th.get("body", "")))
        if marker_fp:
            existing_by_fp[marker_fp] = th

    to_create: list[dict[str, Any]] = []
    to_keep: list[dict[str, Any]] = []
    to_resolve: list[dict[str, Any]] = []

    for fp, finding in active_by_fp.items():
        if fp in existing_by_fp:
            to_keep.append({"fingerprint": fp, "thread_id": existing_by_fp[fp].get("id")})
        else:
            loc = finding.get("location") or {}
            to_create.append(
                {
                    "fingerprint": fp,
                    "path": loc.get("path"),
                    "line": loc.get("start_line") or 1,
                    "body": format_inline_comment(finding),
                }
            )

    for fp, th in existing_by_fp.items():
        if fp not in active_by_fp and not th.get("resolved", False):
            to_resolve.append({"fingerprint": fp, "thread_id": th.get("id")})

    return {"create": to_create, "keep": to_keep, "resolve": to_resolve}


def _https_json(
    base_url: str,
    method: str,
    path: str,
    headers: dict[str, str],
    payload: dict[str, Any] | None = None,
) -> tuple[int, Any]:
    parsed = urlparse(base_url)
    host = parsed.hostname or ""
    if not host:
        raise GuardrailViolation(f"Invalid CI API base URL: {base_url!r}")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    full_path = parsed.path.rstrip("/") + path
    body_bytes = json.dumps(payload).encode("utf-8") if payload is not None else None
    req_headers = {"User-Agent": "PurpleGuard-CI/0.2", "Accept": "application/json", **headers}
    if body_bytes is not None:
        req_headers["Content-Type"] = "application/json"

    conn: http.client.HTTPConnection = (
        http.client.HTTPSConnection(host, port, timeout=15)
        if parsed.scheme == "https"
        else http.client.HTTPConnection(host, port, timeout=15)
    )
    try:
        conn.request(method, full_path, body=body_bytes, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="ignore")
        try:
            data = json.loads(raw) if raw else {}
        except ValueError:
            data = {"raw": raw}
        return resp.status, data
    finally:
        conn.close()


def detect_platform(env: Mapping[str, str]) -> str | None:
    if env.get("CI_MERGE_REQUEST_IID") and env.get("CI_PROJECT_ID"):
        return "gitlab"
    if env.get("GITHUB_REPOSITORY") and (env.get("GITHUB_EVENT_PATH") or env.get("PR_NUMBER")):
        return "github"
    return None


def publish_ci_comments(
    *,
    report_path: Path,
    platform: str | None = None,
    dry_run: bool = False,
    pr_number: str | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Post/update/resolve inline PurpleGuard comments on a GitLab MR or GitHub PR."""
    if not report_path.is_file():
        raise GuardrailViolation(f"PurpleGuard JSON report not found: {report_path}")
    report = json.loads(report_path.read_text(encoding="utf-8"))
    findings = report.get("findings", [])
    env_map = env if env is not None else os.environ

    chosen_platform = (platform or detect_platform(env_map) or "dry-run").lower()

    if dry_run or chosen_platform == "dry-run":
        plan = plan_comment_actions(findings, [])
        return {
            "platform": chosen_platform,
            "dry_run": True,
            "summary": {
                "create": len(plan["create"]),
                "keep": len(plan["keep"]),
                "resolve": len(plan["resolve"]),
            },
            "actions": plan,
        }

    if chosen_platform == "gitlab":
        api_url = env_map.get("CI_API_V4_URL", "https://gitlab.com/api/v4")
        project_id = env_map.get("CI_PROJECT_ID", "")
        mr_iid = pr_number or env_map.get("CI_MERGE_REQUEST_IID", "")
        token = env_map.get("GITLAB_TOKEN") or env_map.get("CI_JOB_TOKEN") or ""
        if not (project_id and mr_iid and token):
            raise GuardrailViolation(
                "GitLab MR commenting requires CI_PROJECT_ID, CI_MERGE_REQUEST_IID, and GITLAB_TOKEN (or CI_JOB_TOKEN)."
            )
        hdrs = {"PRIVATE-TOKEN": token} if env_map.get("GITLAB_TOKEN") else {"JOB-TOKEN": token}
        base_ep = f"/projects/{quote(project_id, safe='')}/merge_requests/{mr_iid}/discussions"

        status, existing_raw = _https_json(api_url, "GET", base_ep, hdrs)
        existing_threads: list[dict[str, Any]] = []
        if status == 200 and isinstance(existing_raw, list):
            for disc in existing_raw:
                notes = disc.get("notes") or []
                if notes:
                    existing_threads.append(
                        {
                            "id": disc.get("id"),
                            "body": notes[0].get("body", ""),
                            "resolved": bool(notes[0].get("resolved", False)),
                        }
                    )

        plan = plan_comment_actions(findings, existing_threads)
        posted = 0
        resolved = 0
        base_sha = env_map.get("CI_MERGE_REQUEST_DIFF_BASE_SHA", "")
        head_sha = env_map.get("CI_COMMIT_SHA", "")

        for item in plan["create"]:
            payload: dict[str, Any] = {"body": item["body"]}
            if item.get("path") and base_sha and head_sha:
                payload["position"] = {
                    "base_sha": base_sha,
                    "start_sha": base_sha,
                    "head_sha": head_sha,
                    "position_type": "text",
                    "new_path": item["path"],
                    "new_line": int(item["line"]),
                }
            st, _ = _https_json(api_url, "POST", base_ep, hdrs, payload)
            if 200 <= st < 300:
                posted += 1

        for item in plan["resolve"]:
            tid = item.get("thread_id")
            if tid:
                st, _ = _https_json(api_url, "PUT", f"{base_ep}/{tid}", hdrs, {"resolved": True})
                if 200 <= st < 300:
                    resolved += 1

        return {
            "platform": "gitlab",
            "dry_run": False,
            "summary": {"created": posted, "kept": len(plan["keep"]), "resolved": resolved},
        }

    if chosen_platform == "github":
        api_url = env_map.get("GITHUB_API_URL", "https://api.github.com")
        repo = env_map.get("GITHUB_REPOSITORY", "")
        token = env_map.get("GITHUB_TOKEN", "")
        pr = pr_number or env_map.get("PR_NUMBER", "")
        if not pr and env_map.get("GITHUB_EVENT_PATH") and Path(env_map["GITHUB_EVENT_PATH"]).is_file():
            ev_data = json.loads(Path(env_map["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
            pr = str((ev_data.get("pull_request") or {}).get("number") or ev_data.get("number") or "")
        if not (repo and pr and token):
            raise GuardrailViolation(
                "GitHub PR commenting requires GITHUB_REPOSITORY, GITHUB_TOKEN, and PR_NUMBER (or GITHUB_EVENT_PATH)."
            )
        hdrs = {
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        comments_ep = f"/repos/{repo}/issues/{pr}/comments"
        status, existing_raw = _https_json(api_url, "GET", comments_ep, hdrs)
        existing_threads = [
            {"id": c.get("id"), "body": c.get("body", ""), "resolved": False}
            for c in (existing_raw if status == 200 and isinstance(existing_raw, list) else [])
        ]
        plan = plan_comment_actions(findings, existing_threads)
        posted = 0
        for item in plan["create"]:
            st, _ = _https_json(api_url, "POST", comments_ep, hdrs, {"body": item["body"]})
            if 200 <= st < 300:
                posted += 1

        return {
            "platform": "github",
            "dry_run": False,
            "summary": {"created": posted, "kept": len(plan["keep"]), "resolved": 0},
        }

    raise GuardrailViolation(f"Unsupported CI platform: {chosen_platform!r}")
