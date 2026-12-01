"""Score every detector mode against a ground-truth set of (entry, bucket) pairs."""

from __future__ import annotations

import json
import math
import time
from pathlib import Path

from .analyzer import MODES, find_cross_tenant_paths
from .labspec import scenario_info
from .model import Environment


def scenario_of(bucket: str) -> str:
    # bucket names look like pf-<account>-<scenario>
    return bucket.split("-", 2)[2]


def prf(found: set, truth: set) -> dict:
    tp, fp, fn = len(found & truth), len(found - truth), len(truth - found)
    p = tp / (tp + fp) if tp + fp else math.nan
    r = tp / (tp + fn) if tp + fn else math.nan
    f1 = 2 * p * r / (p + r) if p + r and not math.isnan(p + r) else math.nan
    return {"tp": tp, "fp": fp, "fn": fn, "precision": p, "recall": r, "f1": f1}


def evaluate(env: Environment, truth: set[tuple[str, str]], truth_source: str) -> dict:
    info = scenario_info()
    modes, flagged = {}, {}
    for mode in MODES:
        t0 = time.perf_counter()
        findings = find_cross_tenant_paths(env, mode)
        ms = (time.perf_counter() - t0) * 1000
        pairs = {(f.entry, f.bucket) for f in findings}
        flagged[mode] = {(f.entry, f.bucket): f for f in findings}
        modes[mode] = {**prf(pairs, truth), "flagged": len(pairs),
                       "unverified": sum(not f.verified for f in findings),
                       "runtime_ms": round(ms, 2)}

    candidates = sorted(truth | set().union(*(set(v) for v in flagged.values())))
    rows = []
    for entry, bucket in candidates:
        s = scenario_of(bucket)
        meta = info.get(s, {})
        pf = flagged["pathfinder"].get((entry, bucket))
        rows.append({
            "entry": entry, "bucket": bucket, "scenario": s,
            "condition_key": meta.get("condition_key", ""),
            "designed": meta.get("expected", "?"),
            "ground_truth": (entry, bucket) in truth,
            **{m: (entry, bucket) in flagged[m] for m in MODES},
            "pathfinder_verified": None if pf is None else pf.verified,
            "pathfinder_path": None if pf is None else pf.path,
        })
    design_mismatch = [r["scenario"] for r in rows
                       if r["designed"] in ("exploitable", "blocked")
                       and (r["designed"] == "exploitable") != r["ground_truth"]]
    return {"truth_source": truth_source, "ground_truth_pairs": len(truth),
            "roles": len(env.roles), "buckets": len(env.buckets),
            "modes": modes, "rows": rows, "design_vs_truth_mismatches": design_mismatch}


def _fmt(x):
    return "--" if isinstance(x, float) and math.isnan(x) else f"{x:.2f}" if isinstance(x, float) else str(x)


def to_markdown(res: dict) -> str:
    out = [f"# Pathfinder results ({res['truth_source']})", "",
           f"{res['roles']} roles, {res['buckets']} buckets, "
           f"{res['ground_truth_pairs']} ground-truth cross-tenant pairs.", "",
           "| Mode | Flagged | TP | FP | FN | Precision | Recall | F1 | Unverified | ms |",
           "|---|---|---|---|---|---|---|---|---|---|"]
    for m, v in res["modes"].items():
        out.append(f"| {m} | {v['flagged']} | {v['tp']} | {v['fp']} | {v['fn']} | "
                   f"{_fmt(v['precision'])} | {_fmt(v['recall'])} | {_fmt(v['f1'])} | "
                   f"{v['unverified']} | {v['runtime_ms']} |")
    out += ["", "| Scenario | Condition key | Designed | Ground truth | "
            + " | ".join(MODES) + " |", "|---|---|---|---|" + "---|" * len(MODES)]
    mark = {True: "✓", False: "·"}
    for r in sorted(res["rows"], key=lambda r: (r["condition_key"], r["scenario"])):
        cells = []
        for m in MODES:
            c = mark[r[m]]
            if m == "pathfinder" and r[m] and r["pathfinder_verified"] is False:
                c = "✓?"
            cells.append(c)
        out.append(f"| {r['scenario']} | {r['condition_key']} | {r['designed']} | "
                   f"{'exploitable' if r['ground_truth'] else 'blocked'} | " + " | ".join(cells) + " |")
    if res["design_vs_truth_mismatches"]:
        out += ["", "Design labels that AWS disagreed with: "
                + ", ".join(res["design_vs_truth_mismatches"])]
    return "\n".join(out) + "\n"


def write_results(res: dict, out_dir: str | Path, stem: str = "results") -> None:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / f"{stem}.json").write_text(json.dumps(res, indent=1, default=str))
    (out_dir / f"{stem}.md").write_text(to_markdown(res))
