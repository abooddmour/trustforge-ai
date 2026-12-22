"""Render a verdict as a PR comment. Everything derived from the PR is treated as hostile text."""
from __future__ import annotations

import json
import re
import urllib.request

from .models import Claim, Verdict

MARKER = "<!-- trustforge-ai -->"
_ICON = {"PASS": "PASS", "REVIEW": "REVIEW", "BLOCK": "BLOCK"}


def _fence(text: str) -> str:
    # choose a fence longer than any backtick run in the text so it cannot break out
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    f = "`" * max(3, longest + 1)
    return f"{f}\n{text}\n{f}"


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").replace("@", "@\u200b")[:200]


def render(verdict: Verdict, claims: list[Claim]) -> str:
    out = [MARKER, f"## TrustForge verdict: **{_ICON[verdict.decision.value]}**",
           f"Commit `{verdict.commit_sha[:12]}`. A human still decides the merge.", ""]
    if claims:
        out += ["| Status | Severity | CWE | Location | Finding |", "|---|---|---|---|---|"]
        for c in claims:
            loc = f"`{_cell(c.evidence[0].file)}:{c.evidence[0].line_start}`" if c.evidence else "no evidence"
            out.append(f"| {c.status.value} | {c.severity.value} | {_cell(c.cwe or '-')} | {loc} | {_cell(c.title)} |")
        out.append("")
        for c in claims:
            if c.evidence and c.evidence[0].excerpt:
                e = c.evidence[0]
                out += [f"<details><summary>Evidence for {_cell(c.id)} ({_cell(e.tool)} @ {e.commit_sha[:7]})</summary>\n",
                        _fence(e.excerpt), "</details>", ""]
    if verdict.reasons:
        out += ["**Gate reasons**"] + [f"- {_cell(r)}" for r in verdict.reasons]
    return "\n".join(out)


def _api(method: str, url: str, token: str, body: dict | None = None):
    if not url.startswith("https://"):
        raise ValueError("GitHub API URL must use https")
    req = urllib.request.Request(  # noqa: S310 (https enforced above)
        url, method=method, data=json.dumps(body).encode() if body else None,
        headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310 (https enforced above)
        return json.load(r)


def upsert_pr_comment(repo: str, pr: int, body: str, token: str, api: str = "https://api.github.com") -> str:
    base = f"{api}/repos/{repo}/issues"
    for c in _api("GET", f"{base}/{pr}/comments?per_page=100", token):
        if MARKER in c["body"]:
            _api("PATCH", f"{base}/comments/{c['id']}", token, {"body": body})
            return "updated"
    _api("POST", f"{base}/{pr}/comments", token, {"body": body})
    return "created"
