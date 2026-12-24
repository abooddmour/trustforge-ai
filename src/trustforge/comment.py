"""Render a verdict as a PR comment. Everything derived from the PR is treated as hostile text."""
from __future__ import annotations

import html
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
    """One table cell or summary line from hostile text: no HTML, no code-span breakout, no table breakout, no @mentions."""
    text = html.escape(text, quote=False).replace("`", "&#96;").replace("[", "&#91;").replace("]", "&#93;")
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ").replace("@", "@\u200b")[:200]


_LIMIT = 60000  # GitHub rejects comments over 65536 characters, which would leave an older verdict standing


def render(verdict: Verdict, claims: list[Claim]) -> str:
    body = _render(verdict, claims, claims, evidence=True)
    shown = len(claims)
    while len(body) > _LIMIT and shown >= 0:
        body = _render(verdict, claims, claims[:shown], evidence=False)
        shown = shown // 2 if shown else -1
    return body[:_LIMIT]


def _render(verdict: Verdict, every: list[Claim], claims: list[Claim], evidence: bool) -> str:
    out = [MARKER, f"## TrustForge verdict: **{_ICON[verdict.decision.value]}**",
           f"Commit `{verdict.commit_sha[:12]}`. A human still decides the merge.", ""]
    if claims:
        out += ["| Status | Severity | CWE | Location | Finding |", "|---|---|---|---|---|"]
        for c in claims:
            loc = f"<code>{_cell(c.evidence[0].file)}:{c.evidence[0].line_start}</code>" if c.evidence else "no evidence"
            out.append(f"| {c.status.value} | {c.severity.value} | {_cell(c.cwe or '-')} | {loc} | {_cell(c.title)} |")
        out.append("")
        for c in claims if evidence else []:
            if c.evidence and c.evidence[0].excerpt:
                e = c.evidence[0]
                out += [f"<details><summary>Evidence for {_cell(c.id)} ({_cell(e.tool)} @ {e.commit_sha[:7]})</summary>\n",
                        _fence(e.excerpt), "</details>", ""]
    if len(claims) < len(every) or not evidence:
        out.append(f"_Shortened to fit a comment: {len(claims)} of {len(every)} findings listed, without evidence._\n")
    if verdict.reasons:
        out += ["**Gate reasons**"] + [f"- {_cell(r)}" for r in verdict.reasons[: max(len(claims), 20)]]
    return "\n".join(out)


def _api(method: str, url: str, token: str, body: dict | None = None):
    if not url.startswith("https://"):
        raise ValueError("GitHub API URL must use https")
    req = urllib.request.Request(  # noqa: S310 (https enforced above)
        url, method=method, data=json.dumps(body).encode() if body else None,
        headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310 (https enforced above)
        return json.load(r)


def _ours(c: dict, author: str) -> bool:
    """Only a marker comment written by the bot itself may be updated; anyone can paste the marker."""
    user = c.get("user") or {}
    return MARKER in (c.get("body") or "") and user.get("type") == "Bot" and user.get("login") == author


def upsert_pr_comment(repo: str, pr: int, body: str, token: str, api: str = "https://api.github.com",
                      author: str = "github-actions[bot]", max_pages: int = 30) -> str:
    base = f"{api}/repos/{repo}/issues"
    for page in range(1, max_pages + 1):
        batch = _api("GET", f"{base}/{pr}/comments?per_page=100&page={page}", token)
        for c in batch:
            if _ours(c, author):
                _api("PATCH", f"{base}/comments/{c['id']}", token, {"body": body})
                return "updated"
        if len(batch) < 100:
            break
    _api("POST", f"{base}/{pr}/comments", token, {"body": body})
    return "created"
