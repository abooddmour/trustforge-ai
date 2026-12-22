"""The Rego gate and the Python gate must agree on every case in the table."""
import itertools
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from trustforge.models import ChallengeStatus as S
from trustforge.models import Claim, Evidence
from trustforge.models import Severity as V
from trustforge.policy import decide

REGO = Path(__file__).resolve().parents[1] / "policy" / "gate.rego"
SHA = "a" * 40
pytestmark = pytest.mark.skipif(shutil.which("opa") is None, reason="opa not installed")


def rego(head_sha, agents_ok, claims):
    inp = {"head_sha": head_sha, "agents_ok": agents_ok,
           "claims": [{"status": c.status.value, "severity": c.severity.value,
                       "evidence_shas": [e.commit_sha for e in c.evidence]} for c in claims]}
    p = subprocess.run(["opa", "eval", "-d", str(REGO), "-I", "--format", "raw", "data.trustforge.gate.decision"],
                       input=json.dumps(inp), capture_output=True, text=True, check=True)
    return p.stdout.strip()


def mk(sev, st, ev):
    evs = {"ok": (Evidence(SHA, "t", "f", 1, 1),), "stale": (Evidence("b" * 40, "t", "f", 1, 1),), "none": ()}[ev]
    return Claim("c", "a", "t", None, sev, evs, st)


def test_parity_single_claim_all_combinations():
    for sev, st, ev in itertools.product(V, S, ["ok", "stale", "none"]):
        c = mk(sev, st, ev)
        assert rego(SHA, True, [c]) == decide(SHA, [c]).decision.value, (sev, st, ev)


def test_parity_pairs_and_failures():
    claims = [mk(V.LOW, S.UNVERIFIED, "ok"), mk(V.HIGH, S.VERIFIED, "ok"), mk(V.HIGH, S.REJECTED, "ok")]
    for r in range(0, 4):
        for combo in itertools.combinations(claims, r):
            assert rego(SHA, True, list(combo)) == decide(SHA, list(combo)).decision.value
    assert rego(SHA, False, []) == decide(SHA, [], agents_ok=False).decision.value == "BLOCK"
    assert rego("", True, []) == decide("", []).decision.value == "BLOCK"
