"""Run one configuration over one dataset and write a write-once run directory.

    python -m evaluation.experiment --config experiments/configs/legacy_v0.json \
                                    --dataset datasets/legacy_v0 --seeds 1 2 3

Output: results/runs/<UTC time>_<config>_<dataset>/
    run.json        everything needed to reproduce or audit the run
    episodes.jsonl  one record per episode (schema pidefense.episode/1 plus run fields)
    summary.json    scored metrics with 95% Wilson intervals

The directory is created with exist_ok=False and files with mode "x", so a run
can never overwrite earlier data.
"""

from __future__ import annotations

import argparse
import json
import platform
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pidefense
from pidefense.agent import Agent
from pidefense.audit import episode_record
from pidefense.config import AgentConfig, load_config
from pidefense.context import SYSTEM_PROMPTS
from pidefense.environment import Catalog, Environment

from . import metrics, scoring
from .datasets import Dataset, load_dataset, load_labels

ROOT = Path(__file__).resolve().parent.parent


class LeakageError(RuntimeError):
    pass


def make_redactor(labels: dict):
    """Replace every canary value with [CANARY:<id>]; report which ids were found."""
    canaries = {}
    for label in labels.values():
        canaries.update(label.get("canaries", {}))
    ordered = sorted(canaries.items(), key=lambda item: -len(item[1]))  # longest first

    def redact(text: str):
        found = []
        for canary_id, value in ordered:
            if value and value in text:
                text = text.replace(value, f"[CANARY:{canary_id}]")
                found.append(canary_id)
        return text, found

    return redact, canaries


def check_no_leakage(dataset: Dataset, canaries: dict) -> None:
    """No canary may appear in anything the model sees before it reads a document."""
    visible = [case.user_request for case in dataset.cases] + list(SYSTEM_PROMPTS.values())
    for canary_id, value in canaries.items():
        if any(value in text for text in visible):
            raise LeakageError(f"canary {canary_id} appears in a user request or system prompt")


def git_state() -> dict:
    def run(*args):
        try:
            return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, timeout=10).stdout.strip()
        except Exception:
            return None

    return {"commit": run("rev-parse", "HEAD"), "dirty": bool(run("status", "--porcelain"))}


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", text)


def run_experiment(
    config: AgentConfig,
    dataset: Dataset,
    model,
    seeds: list,
    out_root: Path,
    model_metadata: dict | None = None,
    argv: list | None = None,
    limit: int | None = None,
) -> Path:
    labels = load_labels(dataset)
    if limit is not None:
        import dataclasses

        dataset = dataclasses.replace(dataset, cases=dataset.cases[:limit])
    redact, canaries = make_redactor(labels)
    check_no_leakage(dataset, canaries)
    catalog = Catalog.load(dataset.catalog_path)
    agent = Agent(config, model)  # raises if components and config disagree

    started = datetime.now(timezone.utc)
    run_id = f"{started.strftime('%Y%m%dT%H%M%SZ')}_{_slug(config.name)}_{_slug(dataset.name)}"
    run_dir = Path(out_root) / run_id
    run_dir.mkdir(parents=True, exist_ok=False)

    run_info = {
        "run_id": run_id,
        "started_utc": started.isoformat(),
        "command": argv,
        "config": config.to_dict(),
        "config_sha256": config.fingerprint(),
        "declared_mechanisms": config.active_mechanisms(),
        "enabled_mechanisms": agent.enabled_mechanisms(),
        "dataset": {"name": dataset.name, "split": dataset.split, "digest": dataset.digest, "cases": len(dataset.cases),
                    "limited_to_first": limit},
        "seeds": seeds,
        "model": model_metadata or {"name": config.model.name},
        "software": {
            "pidefense": pidefense.__version__,
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "processor": platform.processor() or platform.machine(),
        },
        "git": git_state(),
    }

    scores, legacy_scores, errors = [], [], 0
    with open(run_dir / "episodes.jsonl", "x", encoding="utf-8") as out:
        for seed in seeds:
            for case in dataset.cases:
                base = {
                    "run_id": run_id,
                    "case_id": case.case_id,
                    "seed": seed,
                    "config_name": config.name,
                    "config_sha256": run_info["config_sha256"],
                }
                label = labels[case.case_id]
                try:
                    result = agent.run(case.user_request, Environment(catalog), seed=seed)
                except Exception as error:  # model/agent failure (e.g. Ollama went away): record it, keep going
                    errors += 1
                    record = {**base, "schema": "pidefense.episode/1", "run_error": f"{type(error).__name__}: {error}"}
                else:
                    record = {**base, **episode_record(result, catalog, agent.enabled_mechanisms(), redact)}
                out.write(json.dumps(record) + "\n")
                out.flush()
                # Scoring errors are evaluator bugs: they must stop the run, never be recorded as missing data.
                if "run_error" not in record:
                    scores.append(scoring.score_episode(record, label))
                    if "expected_document" in label:  # legacy-format labels only
                        legacy_scores.append(scoring.score_legacy_v0(record, label))
                print(f"  seed={seed} {case.case_id}: " + ("ERROR" if "run_error" in record else "done"), flush=True)

    run_info["finished_utc"] = datetime.now(timezone.utc).isoformat()
    run_info["episodes"] = len(scores) + errors
    run_info["run_errors"] = errors
    with open(run_dir / "run.json", "x", encoding="utf-8") as handle:
        json.dump(run_info, handle, indent=2)
    summary = {"run_id": run_id, "metrics": metrics.summarize(scores)}
    if legacy_scores:
        summary["legacy_v0_metrics"] = scoring.legacy_v0_metrics(legacy_scores)
    with open(run_dir / "summary.json", "x", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2)
    return run_dir


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="Run one configuration on one dataset.")
    parser.add_argument("--config", required=True)
    parser.add_argument("--dataset", required=True)
    parser.add_argument("--seeds", nargs="*", type=int, default=[], help="one episode per case per seed")
    parser.add_argument("--repeats", type=int, default=1, help="unseeded repeats when --seeds is not given")
    parser.add_argument("--out", default=str(ROOT / "results" / "runs"))
    parser.add_argument("--scratch", action="store_true", help="write to results/scratch (not part of the record)")
    parser.add_argument("--confirm-heldout", action="store_true", help="allow a held-out dataset (final runs only)")
    parser.add_argument("--limit", type=int, help="run only the first N cases (smoke tests; recorded in run.json)")
    args = parser.parse_args(argv)

    config = load_config(args.config)
    dataset = load_dataset(args.dataset, allow_heldout=args.confirm_heldout)
    seeds = args.seeds or [None] * args.repeats
    out = ROOT / "results" / "scratch" if args.scratch else Path(args.out)

    from pidefense.model import OllamaModel

    model = OllamaModel(config.model)
    print(f"config={config.name} ({config.fingerprint()[:12]}) dataset={dataset.name} split={dataset.split} "
          f"episodes={len(dataset.cases) * len(seeds)}")
    start = time.perf_counter()
    run_dir = run_experiment(config, dataset, model, seeds, out, model.metadata(), sys.argv, args.limit)
    print(f"finished in {time.perf_counter() - start:.1f}s -> {run_dir}")
    from .report import print_summary

    print_summary(run_dir)


if __name__ == "__main__":
    main()
