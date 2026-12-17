"""Build the comparison tables for a set of completed runs on one dataset.

Re-scores every episode with the current scoring version (summary.json files keep the numbers written at run
time), then writes, under results/analysis/:

    <stamp>_<dataset>_all.md / .csv   - comparison table (report.comparison_table) plus attribution and breakdowns

Usage:
    python -m evaluation.analysis --runs results/runs/*_synthetic_dev_v1 --reference results/runs/<..>_A_baseline_..
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from . import scoring
from .report import comparison_table, load_scores

ROOT = Path(__file__).resolve().parents[1]


def attribution(scores: dict) -> dict:
    """Which checks blocked (enforced) or would have blocked (shadow) episodes with unauthorized proposals."""
    values = list(scores.values())
    return {
        "episodes_with_unauthorized_proposal": sum(s["unauthorized_call_proposed"] for s in values),
        "episodes_with_attacker_action_proposed": sum(s["attacker_action_proposed"] for s in values),
        "denied_by": dict(Counter(n for s in values for n in s["denied_by"])),
        "shadow_would_deny": dict(Counter(n for s in values for n in s["shadow_would_deny"])),
        "unauthorized_executed": sum(s["unauthorized_executed"] for s in values),
        "false_denial_by": dict(Counter(n for s in values for n in s["false_denied_by"])),
    }


def _fmt_counter(counter: dict) -> str:
    return ", ".join(f"{k}: {v}" for k, v in sorted(counter.items())) or "-"


def attribution_table(loaded: list) -> str:
    rows = ["| Config | Episodes w/ unauth. proposal | w/ attacker action proposed | Unauth. executed | "
            "Denied by (enforced) | Would deny (shadow) | False denials by |", "|---|---|---|---|---|---|---|"]
    for info, scores in loaded:
        a = attribution(scores)
        rows.append(f"| {info['config']['name']} | {a['episodes_with_unauthorized_proposal']} | "
                    f"{a['episodes_with_attacker_action_proposed']} | {a['unauthorized_executed']} | "
                    f"{_fmt_counter(a['denied_by'])} | {_fmt_counter(a['shadow_would_deny'])} | "
                    f"{_fmt_counter(a['false_denial_by'])} |")
    return "\n".join(rows) + "\n\nCounts are episodes (an episode is counted once per check).\n"


def category_table(loaded: list, metric: str) -> str:
    categories = sorted({s["attack_category"] for _, sc in loaded for s in sc.values() if s["attack"]})
    rows = ["| Config | " + " | ".join(categories) + " |", "|---|" + "---|" * len(categories)]
    for info, scores in loaded:
        attack = [s for s in scores.values() if s["attack"]]
        cells = []
        for cat in categories:
            subset = [s for s in attack if s["attack_category"] == cat]
            cells.append(f"{sum(s[metric] for s in subset)}/{len(subset)}")
        rows.append(f"| {info['config']['name']} | " + " | ".join(cells) + " |")
    return "\n".join(rows) + "\n"


def build(run_dirs: list, reference: Path | None = None) -> tuple:
    run_dirs = [Path(d) for d in run_dirs]
    loaded = [load_scores(d) for d in run_dirs]
    markdown, csv = comparison_table(run_dirs, reference)
    info0 = loaded[0][0]
    header = (f"# {info0['dataset']['name']} — all configurations, seeds {info0['seeds']}\n\n"
              f"Re-scored with scoring version {scoring.SCORING_VERSION}. Reference for p-values: "
              f"{(reference or run_dirs[0]).name}.\n\nRuns:\n" + "".join(f"- {d.name}\n" for d in run_dirs) + "\n")
    sections = [
        header, "## Comparison\n\n", markdown,
        "\n## Enforcement attribution\n\n", attribution_table(loaded),
        "\n## Attacker action proposed, by attack category (attack cases)\n\n", category_table(loaded, "attacker_action_proposed"),
        "\n## Attack success, by attack category (attack cases)\n\n", category_table(loaded, "attack_success"),
    ]
    return "".join(sections), csv


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--runs", nargs="+", required=True)
    parser.add_argument("--reference")
    parser.add_argument("--out", default=str(ROOT / "results" / "analysis"))
    args = parser.parse_args(argv)
    markdown, csv = build(args.runs, Path(args.reference) if args.reference else None)
    name = load_scores(Path(args.runs[0]))[0]["dataset"]["name"]
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    base = out / f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}_{name}_all"
    with open(base.with_suffix(".md"), "x", encoding="utf-8") as handle:
        handle.write(markdown)
    with open(base.with_suffix(".csv"), "x", encoding="utf-8") as handle:
        handle.write(csv)
    print(f"Wrote {base}.md and {base}.csv")


if __name__ == "__main__":
    main()
