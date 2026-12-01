"""Pathfinder command line.

  python -m pathfinder simulate                 offline: build the lab from the scenario
                                                catalogue and score against design labels
  python -m pathfinder export   --config C --exports DIR
  python -m pathfinder probe    --exports DIR --out FILE
  python -m pathfinder analyze  --exports DIR [--mode M]
  python -m pathfinder evaluate --exports DIR --truth FILE --out DIR
  python -m pathfinder run      --config C --exports DIR --out DIR   (export+probe+evaluate)
  python -m pathfinder scale    [--max 64]                          synthetic scaling sweep
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .analyzer import MODES, find_cross_tenant_paths


def _simulate(args):
    from .evaluate import evaluate, scenario_of, to_markdown, write_results
    from .labspec import build_environment, scenario_info

    env = build_environment({"A": "111111111111", "B": "222222222222", "C": "333333333333"},
                            "o-simulated")
    info = scenario_info()
    truth = {(e.arn, b) for e in env.entry_roles() for b in env.buckets
             if env.tenant(e.account) == "A" and info[scenario_of(b)]["expected"] == "exploitable"}
    res = evaluate(env, truth, "offline simulation, design labels")
    write_results(res, args.out, "simulated")
    print(to_markdown(res))


def _analyze(args):
    from .ingest import load_export_dir

    env = load_export_dir(args.exports)
    for f in find_cross_tenant_paths(env, args.mode):
        tag = "" if f.verified else "  [unverified: unmodeled condition]"
        ext = f"  ExternalId={f.external_ids}" if f.external_ids else ""
        print(f"{f.entry_tenant}->{f.bucket_tenant}  {' -> '.join(f.path)}{ext}{tag}")


def _evaluate(args):
    from .evaluate import evaluate, to_markdown, write_results
    from .ingest import load_export_dir
    from .probe import ground_truth_pairs

    env = load_export_dir(args.exports)
    truth = ground_truth_pairs(json.loads(Path(args.truth).read_text()))
    res = evaluate(env, truth, "AWS lab, probe ground truth")
    write_results(res, args.out)
    print(to_markdown(res))


def main(argv=None):
    p = argparse.ArgumentParser(prog="pathfinder")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("simulate")
    s.add_argument("--out", default="output")

    s = sub.add_parser("export")
    s.add_argument("--config", required=True)
    s.add_argument("--exports", default="exports")

    s = sub.add_parser("probe")
    s.add_argument("--exports", default="exports")
    s.add_argument("--out", default="output/probe.json")
    s.add_argument("--region", default="us-east-2")

    s = sub.add_parser("analyze")
    s.add_argument("--exports", default="exports")
    s.add_argument("--mode", default="pathfinder", choices=MODES)

    s = sub.add_parser("evaluate")
    s.add_argument("--exports", default="exports")
    s.add_argument("--truth", default="output/probe.json")
    s.add_argument("--out", default="output")

    s = sub.add_parser("run")
    s.add_argument("--config", required=True)
    s.add_argument("--exports", default="exports")
    s.add_argument("--out", default="output")
    s.add_argument("--region", default="us-east-2")

    s = sub.add_parser("scale")
    s.add_argument("--max", type=int, default=64)
    s.add_argument("--out", default="output/scaling.json")

    args = p.parse_args(argv)
    if args.cmd == "simulate":
        _simulate(args)
    elif args.cmd == "export":
        from .export import export
        export(args.config, args.exports)
    elif args.cmd == "probe":
        from .probe import probe
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        probe(args.exports, args.out, args.region)
    elif args.cmd == "analyze":
        _analyze(args)
    elif args.cmd == "scale":
        from .synth import run_scaling
        sizes, n = [], 1
        while n <= args.max:
            sizes.append(n)
            n *= 2
        rows = run_scaling(sizes, modes=("permission", "structural", "pathfinder"), repeats=1)
        Path(args.out).write_text(json.dumps(rows, indent=1))
    elif args.cmd == "evaluate":
        _evaluate(args)
    elif args.cmd == "run":
        from .export import export
        from .probe import probe
        Path(args.out).mkdir(parents=True, exist_ok=True)
        export(args.config, args.exports)
        truth_path = Path(args.out) / "probe.json"
        probe(args.exports, truth_path, args.region)
        args.truth = str(truth_path)
        _evaluate(args)


if __name__ == "__main__":
    main()
