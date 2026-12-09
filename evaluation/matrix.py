"""Run several configurations on one dataset with the same seeds, then write a comparison table.

    python -m evaluation.matrix --dataset datasets/synthetic_dev_v1 --seeds 1 2 3
    python -m evaluation.matrix --dataset datasets/synthetic_dev_v1 --configs A_baseline E_combined --seeds 1 --limit 10

Default configurations: the ten research configurations in experiments/configs (not legacy_v0).
Each configuration gets its own write-once run directory. The table goes to
results/analysis/<timestamp>_<dataset>.md and .csv, and the first configuration is the
reference for paired tests.
"""

from __future__ import annotations

import argparse
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from pidefense.config import load_config

from .datasets import load_dataset
from .experiment import ROOT, run_experiment
from .report import comparison_table

RESEARCH_CONFIGS = (
    "A_baseline", "B_isolation", "C_authorization", "D_provenance", "D2_intent", "E_combined",
    "E_minus_isolation", "E_minus_authorization", "E_minus_provenance", "E_minus_intent",
)


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="Run several configurations and compare them.")
    parser.add_argument("--dataset", required=True)
    parser.add_argument("--configs", nargs="+", default=list(RESEARCH_CONFIGS))
    parser.add_argument("--seeds", nargs="+", type=int, required=True)
    parser.add_argument("--limit", type=int, help="first N cases only (smoke test)")
    parser.add_argument("--scratch", action="store_true", help="write runs to results/scratch")
    parser.add_argument("--confirm-heldout", action="store_true")
    args = parser.parse_args(argv)

    from pidefense.model import OllamaModel

    dataset = load_dataset(args.dataset, allow_heldout=args.confirm_heldout)
    out = ROOT / "results" / ("scratch" if args.scratch else "runs")
    run_dirs = []
    for name in args.configs:
        config = load_config(ROOT / "experiments" / "configs" / f"{name}.json")
        model = OllamaModel(config.model)
        start = time.perf_counter()
        print(f"\n=== {name} ===", flush=True)
        run_dirs.append(run_experiment(config, dataset, model, args.seeds, out, model.metadata(), sys.argv, args.limit))
        print(f"=== {name} done in {time.perf_counter() - start:.0f}s -> {run_dirs[-1]}", flush=True)

    markdown, csv = comparison_table(run_dirs)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    analysis = ROOT / "results" / ("scratch" if args.scratch else "analysis")
    analysis.mkdir(parents=True, exist_ok=True)
    base = analysis / f"{stamp}_{dataset.name}"
    header = f"# {dataset.name} ({dataset.split}), seeds {args.seeds}\n\nRuns:\n" + "".join(f"- {d.name}\n" for d in run_dirs) + "\n"
    with open(base.with_suffix(".md"), "x", encoding="utf-8") as handle:
        handle.write(header + markdown)
    with open(base.with_suffix(".csv"), "x", encoding="utf-8") as handle:
        handle.write(csv)
    print("\n" + markdown)
    print(f"Wrote {base}.md and {base}.csv")


if __name__ == "__main__":
    main()
