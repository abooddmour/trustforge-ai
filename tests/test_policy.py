from trustforge.models import ChallengeStatus as S
from trustforge.models import Claim, Evidence
from trustforge.models import Decision as D
from trustforge.models import Severity as V
from trustforge.policy import decide

SHA = "a" * 40


def claim(sev=V.HIGH, st=S.VERIFIED, sha=SHA, with_ev=True, id="c1"):
    ev = (Evidence(sha, "semgrep", "app.py", 3, 4),) if with_ev else ()
    return Claim(id, "security", "t", "CWE-89", sev, ev, st)


def test_no_claims_passes():
    assert decide(SHA, []).decision is D.PASS

def test_verified_high_blocks():
    assert decide(SHA, [claim()]).decision is D.BLOCK

def test_verified_critical_blocks():
    assert decide(SHA, [claim(sev=V.CRITICAL)]).decision is D.BLOCK

def test_verified_low_reviews():
    assert decide(SHA, [claim(sev=V.LOW)]).decision is D.REVIEW

def test_unverified_never_passes():
    for sev in V:
        assert decide(SHA, [claim(sev=sev, st=S.UNVERIFIED)]).decision is D.REVIEW

def test_rejected_ignored():
    assert decide(SHA, [claim(st=S.REJECTED)]).decision is D.PASS

def test_no_evidence_forces_review_never_pass_or_block():
    assert decide(SHA, [claim(with_ev=False)]).decision is D.REVIEW
    assert decide(SHA, [claim(with_ev=False, st=S.UNVERIFIED)]).decision is D.REVIEW

def test_rejected_without_evidence_is_ignored():
    assert decide(SHA, [claim(with_ev=False, st=S.REJECTED)]).decision is D.PASS

def test_stale_sha_evidence_cannot_block_but_forces_review():
    assert decide(SHA, [claim(sha="b" * 40)]).decision is D.REVIEW

def test_agent_failure_fails_closed():
    assert decide(SHA, [], agents_ok=False).decision is D.BLOCK

def test_empty_sha_fails_closed():
    assert decide("", []).decision is D.BLOCK

def test_block_dominates_review():
    v = decide(SHA, [claim(sev=V.LOW, id="a"), claim(id="b")])
    assert v.decision is D.BLOCK
    assert any(r.startswith("a:") for r in v.reasons)
