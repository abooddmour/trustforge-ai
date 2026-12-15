"""Single-process batch: repeat the variants N times so only one sign-in is needed.

Order per repeat: single, trustforge2, hybrid, pipeline (the production code path: scanner claims + model finder + challenge()).
Provider comes from TF_PROVIDER / TF_MODEL / TF_ENDPOINT / TF_API_KEY (default foundry; --endpoint/--deployment override).
Writes evals/results/batch/<variant>-r<k>.json and summary.json (mean/min/max per variant).
Usage: python evals/run_batch.py <bench> <static-claims.json> --endpoint E --deployment D [--repeats 3] [--workers 4]
Resumable: checkpoint evals/results/batch/batch.ckpt.json (gitignored).
"""
import argparse
import json
import os
import statistics as st
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import owasp_llm as E  # noqa: E402

VARIANTS = ["single", "trustforge2", "hybrid", "pipeline"]


def pick(res, split=None):
    o = res.get("overall") or res["strict_verified_only"]["overall"]
    if split:
        o = (res.get("by_split") or res["strict_verified_only"]["by_split"])[split]
    return o["precision"], o["recall"]


def summarize(results):
    out = {}
    for v, runs in results.items():
        row = {"repeats": len(runs)}
        for label, split in (("all", None), ("eval_half", "eval")):
            for i, name in enumerate(("precision", "recall")):
                xs = [pick(r, split)[i] for r in runs if pick(r, split)[i] is not None]
                if xs:
                    row[f"{label}_{name}"] = {"mean": st.mean(xs), "min": min(xs), "max": max(xs)}
        out[v] = row
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("bench", type=Path); ap.add_argument("claims", type=Path)
    ap.add_argument("--endpoint"); ap.add_argument("--deployment"); ap.add_argument("--fake", action="store_true")
    ap.add_argument("--variants", default=",".join(VARIANTS)); ap.add_argument("--env-file", type=Path, help="KEY=VALUE file with TF_* settings (keep outside the repo)")
    ap.add_argument("--repeats", type=int, default=3); ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--outdir", type=Path, default=Path(__file__).parent / "results" / "batch")
    a = ap.parse_args()
    if a.fake:
        from trustforge.llm import FakeProvider
        llm = FakeProvider({"Judge": "VULNERABLE", "Verify": "VERDICT: VERIFIED"})
    else:
        from trustforge.providers import load_env_file, make_provider
        if a.env_file:
            os.environ.update(load_env_file(a.env_file))
        cred = None
        if (os.environ.get("TF_PROVIDER") or "foundry") == "foundry":
            from azure.identity import DeviceCodeCredential
            cred = DeviceCodeCredential(tenant_id=os.environ.get("TF_TENANT") or None)
        llm = make_provider({**os.environ, **({"TF_ENDPOINT": a.endpoint} if a.endpoint else {}), **({"TF_MODEL": a.deployment} if a.deployment else {})}, credential=cred)
    a.outdir.mkdir(parents=True, exist_ok=True)
    claims = json.loads(a.claims.read_text())
    ck = a.outdir / "batch.ckpt.json"
    E.CKPT_PATH = ck
    ckpt = json.loads(ck.read_text()) if ck.exists() else {}
    results = {v: [] for v in VARIANTS}
    try:
        for k in range(1, a.repeats + 1):
            E.RUN = f"r{k}:"
            for v in a.variants.split(","):
                res = E.run_parallel(a.bench, claims, v, llm, ckpt, a.workers)
                (a.outdir / f"{v}-r{k}.json").write_text(json.dumps(res, indent=2))
                results[v].append(res)
                print(f"r{k} {v}", pick(res), flush=True)
    finally:
        ck.write_text(json.dumps(ckpt))
    (a.outdir / "summary.json").write_text(json.dumps(summarize(results), indent=2))
    print(json.dumps(summarize(results), indent=2))


if __name__ == "__main__":
    main()
