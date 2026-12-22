"""Property-based tests: the safety rules must hold for any input, not only the hand-picked cases."""
import re

from hypothesis import given, settings
from hypothesis import strategies as st

from trustforge.challenger import parse_verdict_v2
from trustforge.comment import render
from trustforge.finder import parse_finding
from trustforge.models import ChallengeStatus, Claim, Decision, Evidence, Severity, Verdict
from trustforge.policy import decide

HEAD = "h" * 40
OTHER = "o" * 40

evidence = st.builds(Evidence, commit_sha=st.sampled_from([HEAD, OTHER]), tool=st.just("semgrep"),
                     file=st.text(min_size=1, max_size=30), line_start=st.integers(1, 500), line_end=st.integers(1, 500),
                     excerpt=st.text(max_size=200))
claims = st.lists(st.builds(Claim, id=st.text(min_size=1, max_size=20), agent=st.just("sec"), title=st.text(max_size=80),
                            cwe=st.one_of(st.none(), st.text(max_size=12)), severity=st.sampled_from(list(Severity)),
                            evidence=st.lists(evidence, max_size=3).map(tuple), status=st.sampled_from(list(ChallengeStatus))),
                  max_size=8)


@settings(max_examples=400)
@given(claims)
def test_gate_never_passes_a_live_claim(cs):
    v = decide(HEAD, cs)
    live = [c for c in cs if c.status is not ChallengeStatus.REJECTED]
    assert (v.decision is Decision.PASS) == (not live)


@settings(max_examples=400)
@given(claims)
def test_only_verified_high_with_bound_evidence_blocks(cs):
    def bound(c):
        return bool(c.evidence) and all(e.commit_sha == HEAD for e in c.evidence)
    expect_block = any(c.status is ChallengeStatus.VERIFIED and c.severity in (Severity.HIGH, Severity.CRITICAL) and bound(c) for c in cs)
    assert (decide(HEAD, cs).decision is Decision.BLOCK) == expect_block


@given(claims, st.booleans())
def test_gate_fails_closed_without_sha_or_on_agent_failure(cs, agents_ok):
    assert decide("", cs, agents_ok).decision is Decision.BLOCK
    assert decide(HEAD, cs, agents_ok=False).decision is Decision.BLOCK


@settings(max_examples=300)
@given(claims, st.lists(st.text(max_size=60), max_size=3))
def test_comment_cannot_mention_anyone_or_break_its_fences(cs, reasons):
    md = render(Verdict(Decision.REVIEW, HEAD, tuple(reasons)), cs)
    inside = False
    fence = None
    for line in md.splitlines():
        if not inside and line and set(line) == {"`"} and len(line) >= 3:
            inside, fence = True, line
            continue
        if inside:
            if line == fence:
                inside = False
            else:
                assert not (line and set(line) == {"`"} and len(line) >= len(fence)), "evidence closed the fence early"
            continue
        assert not re.search(r"@[A-Za-z0-9_-]", line), "a live @mention outside a code block"
    assert not inside


@given(st.text())
def test_model_replies_never_crash_the_parsers(reply):
    assert parse_verdict_v2(reply) in set(ChallengeStatus)
    vuln, line, cwe = parse_finding(reply)
    assert vuln in (True, False, None) and (line is None or line >= 0) and (cwe is None or cwe.startswith("CWE-"))
