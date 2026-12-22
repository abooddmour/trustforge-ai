"""Static-only baseline on OWASP Benchmark for Python (GPL-3.0; NOT vendored, pass the path).

Usage: python evals/owasp_static.py /path/to/BenchmarkPython evals/results/static-only.json
A test file counts as "flagged" if Semgrep emits a claim whose CWE maps to the test's category.
Only categories our rules target are scored (the rest would be 0% recall by construction).
"""
import csv
import hashlib
import json
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

RULES = Path(__file__).resolve().parents[1] / "src" / "trustforge" / "rules" / "python-security.yml"
# benchmark category -> (benchmark CWE label, accepted rule CWEs)
SCOPE = {"sqli": {"CWE-89"}, "cmdi": {"CWE-78"}, "codeinj": {"CWE-94", "CWE-95"},
         "deserialization": {"CWE-502"}, "hash": {"CWE-327", "CWE-328"}}


def main(bench: Path, out: Path):
    rows = [r for r in csv.reader(open(bench / "expectedresults-0.1.csv")) if r and not r[0].startswith("#")]
    p = subprocess.run(["semgrep", "--config", str(RULES), "--json", "--metrics=off", "--disable-version-check", "--quiet", "testcode"],
                       cwd=bench, capture_output=True, text=True, timeout=1800)
    data = json.loads(p.stdout)
    hits = defaultdict(set)
    spans = defaultdict(list)
    for r in data["results"]:
        hits[Path(r["path"]).stem].add(r["extra"]["metadata"]["cwe"])
        spans[Path(r["path"]).stem].append({"cwe": r["extra"]["metadata"]["cwe"], "rule": r["check_id"].split(".")[-1],
                                            "line_start": r["start"]["line"], "line_end": r["end"]["line"]})
    per = defaultdict(lambda: dict(tp=0, fp=0, fn=0, tn=0))
    for name, cat, real, _cwe in (r[:4] for r in rows):
        if cat not in SCOPE:
            continue
        flagged = bool(hits[name] & SCOPE[cat])
        k = ("tp" if flagged else "fn") if real == "true" else ("fp" if flagged else "tn")
        per[cat][k] += 1
    tot = dict(tp=0, fp=0, fn=0, tn=0)
    for c in per.values():
        for k in tot:
            tot[k] += c[k]
    def m(c):
        p_ = c["tp"] / (c["tp"] + c["fp"]) if c["tp"] + c["fp"] else None
        r_ = c["tp"] / (c["tp"] + c["fn"]) if c["tp"] + c["fn"] else None
        return {**c, "precision": p_, "recall": r_}
    res = {"variant": "static-only (semgrep, local rules)", "benchmark_commit": subprocess.run(
               ["git", "rev-parse", "HEAD"], cwd=bench, capture_output=True, text=True).stdout.strip(),
           "rules_sha256": hashlib.sha256(RULES.read_bytes()).hexdigest(), "semgrep_errors": len(data.get("errors", [])),
           "scored_categories": sorted(SCOPE), "per_category": {k: m(v) for k, v in sorted(per.items())}, "overall": m(tot)}
    out.write_text(json.dumps(res, indent=2))
    # metadata only (test name, category, label, hit locations): no benchmark source is copied
    meta = {n: {"category": c, "real": rl == "true", "hits": spans.get(n, [])} for n, c, rl, _ in (r[:4] for r in rows) if c in SCOPE}
    out.with_name("static-claims.json").write_text(json.dumps({"benchmark_commit": res["benchmark_commit"], "tests": meta}, indent=1))
    print(json.dumps(res["overall"]), "errors:", res["semgrep_errors"])


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
