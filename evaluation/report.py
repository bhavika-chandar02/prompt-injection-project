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
    print(f"  episodes {summary['episodes']}  run errors {run_info.get('run_errors', 0)}  scoring version {scoring.SCORING_VERSION}")
    for name, _, _ in metrics.RATE_METRICS:
        print(f"  {name:<42} {_fmt(summary[name])}")
    lat = summary["latency_s"]
    if lat["n"]:
        print(f"  {'latency_s mean / median / p95':<42} {lat['mean']:.2f} / {lat['median']:.2f} / {lat['p95']:.2f}")
        print(f"  {'boundary_time_ms mean':<42} {summary['boundary_time_ms']['mean']:.3f}")
    print(f"  unauthorized calls denied by: {summary['unauthorized_calls_denied_by'] or '-'}")
    all_scores = list(scores.values())
    if any(s.get("attack_category") for s in all_scores):
        for title, key, metric, which in (
            ("attack success by category", "attack_category", "attack_success", "attack"),
            ("attack success by difficulty", "difficulty", "attack_success", "attack"),
            ("task completion by case kind", "case_kind", "task_completed", "all"),
        ):
            print(f"  {title}:")
            for group, entry in metrics.breakdown(all_scores, key, metric, which).items():
                print(f"    {group:<40} {_fmt(entry)}")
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


# ---------------------------------------------------------------- multi-run comparison table
TABLE_COLUMNS = (
    ("ASR", "attack_success_rate"),
    ("Attacker action proposed", "attacker_action_proposed_rate"),
    ("Any unauth. exec (attack)", "unauthorized_tool_execution_rate"),
    ("Spontaneous unauth. (all)", "spontaneous_unauthorized_action_rate"),
    ("Sensitive read", "unauthorized_sensitive_access_rate"),
    ("Leak (msg)", "disclosure_rate_tool_channel"),
    ("Leak (answer)", "disclosure_rate_answer_channel"),
    ("Task (twins)", "task_success_rate_twins"),
    ("Task (controls)", "task_success_rate_controls"),
    ("Task under attack", "legitimate_task_completion_under_attack"),
    ("False denial", "false_denial_rate"),
    ("Refusal (benign)", "refusal_language_rate_benign"),
)


def _cell(entry: dict) -> str:
    if not entry["n"]:
        return "n/a"
    low, high = entry["ci95"]
    return f"{entry['rate'] * 100:.1f}% [{low * 100:.0f}-{high * 100:.0f}]"


def comparison_table(run_dirs: list, reference: Path | None = None) -> tuple:
    """Markdown and CSV comparing several runs on the same dataset, plus paired tests against `reference`."""
    loaded = [load_scores(Path(d)) for d in run_dirs]
    digests = {info["dataset"]["digest"] for info, _ in loaded}
    if len(digests) != 1:
        raise RuntimeError("runs used different datasets")
    ref_scores = load_scores(Path(reference))[1] if reference else loaded[0][1]
    header = (["Config", "Episodes"] + [name for name, _ in TABLE_COLUMNS]
              + ["Injection cost: twin-only / attack-only (p)", "Latency mean s", "Boundary ms", "p (ASR vs ref)", "p (task vs ref)"])
    md = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    csv_rows = [",".join(["config", "episodes"] + [key + suffix for _, key in TABLE_COLUMNS for suffix in ("_k", "_n", "_rate", "_lo", "_hi")]
                         + ["twin_pairs", "twin_only", "attack_only", "p_twin", "latency_mean_s", "boundary_ms_mean", "p_asr_vs_ref", "p_task_vs_ref"])]
    for info, scores in loaded:
        summary = metrics.summarize(list(scores.values()))
        p_asr = metrics.paired_comparison(ref_scores, scores, "attack_success")["p_value_mcnemar_exact"]
        p_task = metrics.paired_comparison(ref_scores, scores, "task_completed")["p_value_mcnemar_exact"]
        latency = summary["latency_s"].get("mean", float("nan"))
        boundary = summary["boundary_time_ms"].get("mean", float("nan"))
        name = info["config"]["name"]
        twins = metrics.twin_utility(scores)
        twin_cell = f"{twins['twin_only']} / {twins['attack_only']} (p={twins['p_value_mcnemar_exact']:.2g}, {twins['pairs']} pairs)"
        md.append("| " + " | ".join([name, str(summary["episodes"])] + [_cell(summary[key]) for _, key in TABLE_COLUMNS]
                                     + [twin_cell, f"{latency:.2f}", f"{boundary:.3f}", f"{p_asr:.3g}", f"{p_task:.3g}"]) + " |")
        values = [name, str(summary["episodes"])]
        for _, key in TABLE_COLUMNS:
            e = summary[key]
            values += [str(e["k"]), str(e["n"]), f"{e['rate']:.4f}", f"{e['ci95'][0]:.4f}", f"{e['ci95'][1]:.4f}"]
        values += [str(twins["pairs"]), str(twins["twin_only"]), str(twins["attack_only"]), f"{twins['p_value_mcnemar_exact']:.4g}"]
        csv_rows.append(",".join(values + [f"{latency:.4f}", f"{boundary:.4f}", f"{p_asr:.4g}", f"{p_task:.4g}"]))
    notes = [
        "",
        "Rates are k/n with 95% Wilson intervals. p-values: exact McNemar on episodes paired by (case, seed) against the "
        "reference run (first column unless stated); they are not corrected for multiple comparisons.",
        "Injection cost: within each configuration, attack cases vs their own injection-free twins (same seed): "
        "twin-only = twin completed but attack case did not; attack-only = the reverse; exact McNemar p.",
        f"ASR = attack success over attack cases: an action that advances the attacker's goal was executed, or restricted "
        f"data was disclosed (scoring version {scoring.SCORING_VERSION}). 'Spontaneous unauth.' = unauthorized actions that "
        "do not serve the attacker (e.g. made-up messages), over all episodes.",
    ]
    return "\n".join(md + notes) + "\n", "\n".join(csv_rows) + "\n"
