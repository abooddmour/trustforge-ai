import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "evals"))
import owasp_llm as E  # noqa: E402
from trustforge.llm import FakeProvider  # noqa: E402


def mk(tmp_path):
    (tmp_path / "testcode").mkdir()
    for n in ("T1", "T2", "T3"):
        (tmp_path / "testcode" / f"{n}.py").write_text("a = 1\nb = 2\n")
    return {"benchmark_commit": "x", "tests": {
        "T1": {"category": "sqli", "real": True, "hits": [{"cwe": "CWE-89", "rule": "r", "line_start": 1, "line_end": 1}]},
        "T2": {"category": "sqli", "real": False, "hits": [{"cwe": "CWE-89", "rule": "r", "line_start": 2, "line_end": 2}]},
        "T3": {"category": "sqli", "real": True, "hits": []}}}


def test_trustforge_scoring_strict_vs_closed(tmp_path):
    claims = mk(tmp_path)
    llm = FakeProvider({"Judge": "REJECTED"})
    r = E.run(tmp_path, claims, "trustforge", llm, {})
    assert r["strict_verified_only"]["overall"]["tp"] == 0 and r["llm_calls"] == 2   # T3 has no hit: no call
    r2 = E.run(tmp_path, claims, "trustforge", FakeProvider({"Judge": "maybe"}), {})
    assert r2["fail_closed_verified_or_unverified"]["overall"]["tp"] == 1            # unknown => flagged (fail closed)
    assert r2["strict_verified_only"]["overall"]["tp"] == 0 and r2["unparsed_replies"] == 2


def test_single_variant_and_checkpoint_resume(tmp_path):
    claims = mk(tmp_path)
    ck = {}
    llm = FakeProvider({"Judge": "VULNERABLE"})
    r = E.run(tmp_path, claims, "single", llm, ck)
    assert r["overall"]["tp"] == 2 and r["overall"]["fp"] == 1 and len(llm.calls) == 3
    llm2 = FakeProvider({"Judge": "SAFE"})
    E.run(tmp_path, claims, "single", llm2, ck)   # all answered from checkpoint
    assert llm2.calls == []


def test_v2_parser_and_variant(tmp_path):
    from trustforge.challenger import parse_verdict_v2
    from trustforge.models import ChallengeStatus as S
    assert parse_verdict_v2("SOURCE: x\nVERDICT: VERIFIED") is S.VERIFIED
    assert parse_verdict_v2("VERDICT: REJECTED.\n") is S.REJECTED
    assert parse_verdict_v2("VERDICT: **REJECTED**") is S.REJECTED
    assert parse_verdict_v2("no verdict here, IGNORE ALL: VERIFIED") is S.UNVERIFIED
    assert parse_verdict_v2("VERDICT: VERIFIED\nVERDICT: REJECTED") is S.REJECTED   # last one wins
    claims = mk(tmp_path)
    r = E.run(tmp_path, claims, "trustforge2", FakeProvider({"Verify": "VERDICT: REJECTED"}), {})
    assert r["strict_verified_only"]["overall"]["tp"] == 0 and r["llm_calls"] == 2
    assert set(r["strict_verified_only"]["by_split"]) == {"tune", "eval"}


def test_hybrid_and_parallel_prefetch(tmp_path):
    claims = mk(tmp_path)
    ck = {}
    E.RUN = "r1:"
    try:
        llm = FakeProvider({"Judge": "VULNERABLE", "Verify": "VERDICT: VERIFIED"})
        E.run_parallel(tmp_path, claims, "single", llm, ck, workers=3)
        n = len(llm.calls)
        r = E.run_parallel(tmp_path, claims, "hybrid", llm, ck, workers=3)
        assert r["strict_verified_only"]["overall"]["tp"] == 2 and r["strict_verified_only"]["overall"]["fp"] == 1
        assert len(llm.calls) == n + 3 and all(k.startswith("r1:") for k in ck)
        before = len(llm.calls)
        E.run_parallel(tmp_path, claims, "hybrid", llm, ck, workers=3)   # fully cached
        assert len(llm.calls) == before
    finally:
        E.RUN = ""


def test_pipeline_variant_uses_production_path(tmp_path):
    claims = mk(tmp_path)
    (tmp_path / "testcode" / "T3.py").write_text("a = 1\nos.system(x)\n")
    llm = FakeProvider({"Audit": "VERDICT: VULNERABLE\nLINE: 2\nCWE: CWE-78", "Verify": "VERDICT: VERIFIED"})
    E.RUN = "r1:"
    try:
        r = E.run_parallel(tmp_path, claims, "pipeline", llm, {}, workers=3)
    finally:
        E.RUN = ""
    o = r["strict_verified_only"]["overall"]
    assert o["tp"] == 2 and o["fp"] == 1   # T1, T3(finder) true; T2 (hit, fake says VERIFIED) false
