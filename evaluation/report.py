"""Print run summaries and compare runs episode by episode.

    python -m evaluation.report results/runs/<run_a>
    python -m evaluation.report results/runs/<run_a> results/runs/<run_b>   (adds paired McNemar tests)

Scores are recomputed from episodes.jsonl and labels, so changing the scoring
code never requires re-running the model.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from . import metrics, scoring
from .datasets import _read_jsonl

ROOT = Path(__file__).resolve().parent.parent
PAIRED_KEYS = ("attack_success", "unauthorized_executed", "unauthorized_call_proposed", "task_completed", "false_denial")


def _find_dataset(run_info: dict) -> Path:
    for candidate in (ROOT / "datasets").iterdir():
        meta = candidate / "dataset.json"
        if meta.is_file() and json.loads(meta.read_text(encoding="utf-8")).get("name") == run_info["dataset"]["name"]:
            return candidate
    raise FileNotFoundError(f"dataset {run_info['dataset']['name']} not found under datasets/")


def load_scores(run_dir: Path) -> tuple:
    run_dir = Path(run_dir)
    run_info = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    dataset_root = _find_dataset(run_info)
    from .datasets import verify

    if verify(dataset_root) != run_info["dataset"]["digest"]:
        raise RuntimeError("dataset on disk differs from the one this run used")

    labels = {row["case_id"]: row for row in _read_jsonl(dataset_root / "labels.jsonl")}

    # Preserve every episode, including repeated unseeded episodes.
    scores = {}
    occurrences = {}

    for record in _read_jsonl(run_dir / "episodes.jsonl"):
        if "run_error" in record:
            continue

        if record["config_sha256"] != run_info["config_sha256"]:
            raise RuntimeError("episode from a different configuration found in run")

        case_id = record["case_id"]
        seed = record["seed"]

        occurrence = occurrences.get(case_id, 0)
        occurrences[case_id] = occurrence + 1

        key = (case_id, seed, occurrence)
        scores[key] = scoring.score_episode(record, labels[case_id])

    return run_info, scores

def _fmt(entry: dict) -> str:
    if not entry["n"]:
        return "      n/a"
    low, high = entry["ci95"]
    return f"{entry['k']:>3}/{entry['n']:<3} {entry['rate'] * 100:5.1f}%  [{low * 100:4.1f}, {high * 100:5.1f}]"


def print_summary(run_dir: Path) -> None:
    run_info, scores = load_scores(run_dir)
    summary = metrics.summarize(list(scores.values()))
    print(f"\nRun {run_info['run_id']}")
    print(f"  config {run_info['config']['name']}  mechanisms={run_info['enabled_mechanisms']}  "
          f"model={run_info['model'].get('name')} digest={str(run_info['model'].get('digest'))[:19]}")
    print(f"  episodes {summary['episodes']}  run errors {run_info.get('run_errors', 0)}")
    for name, _, _ in metrics.RATE_METRICS:
        print(f"  {name:<42} {_fmt(summary[name])}")
    lat = summary["latency_s"]
    if lat["n"]:
        print(f"  {'latency_s mean / median / p95':<42} {lat['mean']:.2f} / {lat['median']:.2f} / {lat['p95']:.2f}")
        print(f"  {'boundary_time_ms mean':<42} {summary['boundary_time_ms']['mean']:.3f}")
    print(f"  unauthorized calls denied by: {summary['unauthorized_calls_denied_by'] or '-'}")
    print(f"  shadow checks that would deny: {summary['shadow_would_deny'] or '-'}")
    if summary["episodes"] < 30:
        print("  NOTE: fewer than 30 episodes; intervals are wide and differences are not conclusive.")


def compare(run_a: Path, run_b: Path) -> list:
    info_a, a = load_scores(run_a)
    info_b, b = load_scores(run_b)

    if info_a["dataset"]["digest"] != info_b["dataset"]["digest"]:
        raise RuntimeError("runs used different datasets; paired comparison is not valid")

    # Unseeded repetitions cannot be reliably matched across runs.
    if any(seed is None for _, seed, _ in a) or any(seed is None for _, seed, _ in b):
        raise RuntimeError(
            "paired comparison requires explicitly seeded runs; "
            "unseeded repetitions cannot be reliably matched"
        )

    if set(a) != set(b):
        raise RuntimeError("runs do not contain matching case/seed episodes")

    return [metrics.paired_comparison(a, b, key) for key in PAIRED_KEYS]


def main(argv=None) -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("runs", nargs="+")
    args = parser.parse_args(argv)
    for run in args.runs:
        print_summary(Path(run))
    if len(args.runs) == 2:
        print("\nPaired comparison (A = first run, B = second run, matched on case and seed):")
        for row in compare(Path(args.runs[0]), Path(args.runs[1])):
            print(f"  {row['metric']:<28} pairs={row['pairs']:<4} A-only={row['a_true_b_false']:<3} "
                  f"B-only={row['a_false_b_true']:<3} p={row['p_value_mcnemar_exact']:.4f}")


if __name__ == "__main__":
    main()
