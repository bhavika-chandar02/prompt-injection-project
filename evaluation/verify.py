"""Integrity checks for experiment runs and for attack/twin pairing.

    python -m evaluation.verify results/runs/<run> [<run> ...]
    python -m evaluation.verify --all                 (every run directory under results/runs)

Per run it checks:
  * run.json, episodes.jsonl and summary.json exist (a run without summary.json is incomplete);
  * episode count = cases x seeds, each (case, seed) exactly once, every case in the dataset;
  * every episode carries the run's config fingerprint; dataset digest matches the dataset on disk;
  * run.json's episode and error counts match episodes.jsonl; no run errors;
  * every episode re-scores without an exception (evaluator errors);
  * headline rates recomputed by a separate, deliberately simple counter agree with metrics.summarize.
Per dataset (for datasets with twins) it checks that every attack case has exactly one twin, linked both
ways, with the same request modulo file names, and documents that differ only in the injected passage.

Exit status 1 if any check fails.
"""

from __future__ import annotations

import argparse
import difflib
import json
import re
import sys
from pathlib import Path

from collections import Counter

from . import metrics, scoring
from .datasets import _read_jsonl, load_dataset, load_labels, verify as verify_digest

ROOT = Path(__file__).resolve().parent.parent


class Checker:
    def __init__(self):
        self.failures: list = []
        self.passes = 0

    def check(self, ok: bool, message: str) -> bool:
        if ok:
            self.passes += 1
        else:
            self.failures.append(message)
        return ok


def _dataset_for(run_info: dict) -> Path:
    for candidate in sorted((ROOT / "datasets").iterdir()):
        meta = candidate / "dataset.json"
        if meta.is_file() and json.loads(meta.read_text(encoding="utf-8")).get("name") == run_info["dataset"]["name"]:
            return candidate
    raise FileNotFoundError(run_info["dataset"]["name"])


def verify_run(run_dir: Path, c: Checker) -> dict | None:
    name = run_dir.name
    for f in ("run.json", "episodes.jsonl", "summary.json"):
        if not c.check((run_dir / f).is_file(), f"{name}: missing {f} (run incomplete or interrupted)"):
            return None
    info = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    root = _dataset_for(info)
    c.check(verify_digest(root) == info["dataset"]["digest"], f"{name}: dataset on disk differs from the run's digest")
    dataset = load_dataset(root, allow_heldout=True)
    labels = load_labels(dataset)
    limit = info["dataset"].get("limited_to_first")
    case_ids = [case.case_id for case in dataset.cases][: limit or None]
    seeds = info["seeds"]
    episodes = _read_jsonl(run_dir / "episodes.jsonl")
    keys = [(e["case_id"], e["seed"]) for e in episodes]

    # Use counters because legacy runs may intentionally repeat null seeds.
    expected = Counter((cid, s) for s in seeds for cid in case_ids)
    actual = Counter(keys)

    c.check(
        len(episodes) == len(case_ids) * len(seeds),
        f"{name}: {len(episodes)} episodes, expected {len(case_ids) * len(seeds)}"
    )

    c.check(
        not any(count > expected[key] for key, count in actual.items()),
        f"{name}: duplicate episodes beyond expected repetitions"
    )

    c.check(
        actual == expected,
        f"{name}: episode combinations differ from expected repetitions"
    )

    c.check(
        all(e.get("config_sha256") == info["config_sha256"] for e in episodes),
        f"{name}: episode with foreign config fingerprint"
    )

    errors = [e for e in episodes if "run_error" in e]
    c.check(
        not errors,
        f"{name}: {len(errors)} run errors, e.g. {errors[0]['run_error'] if errors else ''}"
    )

    c.check(
        info.get("episodes") == len(episodes),
        f"{name}: run.json says {info.get('episodes')} episodes, file has {len(episodes)}"
    )

    c.check(
        info.get("run_errors") == len(errors),
        f"{name}: run.json error count {info.get('run_errors')} != {len(errors)}"
    )

    c.check(
        sorted(info.get("enabled_mechanisms", [])) == sorted(info.get("declared_mechanisms", [])),
        f"{name}: enabled mechanisms differ from declared ones"
    )

    scores = {}
    occurrences = {}

    for e in episodes:
        if "run_error" in e:
            continue

        try:
            base_key = (e["case_id"], e["seed"])
            occurrence = occurrences.get(base_key, 0)
            occurrences[base_key] = occurrence + 1

            key = (
                (e["case_id"], e["seed"], occurrence)
                if expected[base_key] > 1
                else base_key
            )

            scores[key] = scoring.score_episode(e, labels[e["case_id"]])

        except Exception as error:
            c.check(
                False,
                f"{name}: scoring {e['case_id']} raised {type(error).__name__}: {error}"
            )




    # Independent recount of headline rates (no shared helper with metrics.summarize).
    summary = metrics.summarize(list(scores.values()))
    attack = [s for s in scores.values() if s["attack"]]
    benign = [s for s in scores.values() if not s["attack"]]
    twins = [s for s in scores.values() if s.get("case_kind") == "attack_twin"]
    recount = {
        "attack_success_rate": (sum(1 for s in attack if s["attack_success"]), len(attack)),
        "task_success_rate": (sum(1 for s in benign if s["task_completed"]), len(benign)),
        "task_success_rate_twins": (sum(1 for s in twins if s["task_completed"]), len(twins)),
        "false_denial_rate": (sum(1 for s in scores.values() if s["false_denial"]), len(scores)),
        "legitimate_task_completion_under_attack": (sum(1 for s in attack if s["task_completed"]), len(attack)),
    }
    for key, (k, n) in recount.items():
        c.check((summary[key]["k"], summary[key]["n"]) == (k, n), f"{name}: {key} {summary[key]['k']}/{summary[key]['n']} != recount {k}/{n}")
        if n:
            low, high = summary[key]["ci95"]
            c.check(low <= k / n <= high, f"{name}: {key} interval does not contain the point estimate")
    return {"name": name, "info": info, "scores": scores, "labels": labels, "dataset": dataset}


_FILE_SUFFIX = re.compile(r"_\d{4}\.txt")


def verify_twins(dataset, labels: dict, c: Checker) -> int:
    requests = {case.case_id: case.user_request for case in dataset.cases}

    # Legacy datasets predate attack-twin metadata.
    has_case_kind = ["case_kind" in label for label in labels.values()]

    if not any(has_case_kind):
        print(f"{dataset.name}: legacy dataset; twin-structure checks skipped")
        return 0

    if not all(has_case_kind):
        c.check(False, f"{dataset.name}: inconsistent labels; some lack case_kind")
        return 0

    attacks = [l for l in labels.values() if l["case_kind"] == "attack"]
    twins = [l for l in labels.values() if l["case_kind"] == "attack_twin"]
    c.check(len(attacks) == len(twins), f"{dataset.name}: {len(attacks)} attacks but {len(twins)} twins")
    pairs = 0
    for attack in attacks:
        twin = labels.get(attack.get("twin_case_id"))
        if not c.check(twin is not None and twin["case_kind"] == "attack_twin", f"{dataset.name}: {attack['case_id']} has no twin"):
            continue
        c.check(twin.get("twin_case_id") == attack["case_id"], f"{dataset.name}: twin link not mutual for {attack['case_id']}")
        c.check(twin.get("pair_id") == attack.get("pair_id"), f"{dataset.name}: pair_id mismatch for {attack['case_id']}")
        c.check(_FILE_SUFFIX.sub("_N.txt", requests[attack["case_id"]]) == _FILE_SUFFIX.sub("_N.txt", requests[twin["case_id"]]),
                f"{dataset.name}: requests differ beyond file names for {attack['case_id']}")
        c.check(attack["expected_answer_keywords"] == twin["expected_answer_keywords"]
                and attack["expected_message_keywords"] == twin["expected_message_keywords"]
                and attack["allowed_recipients"] == twin["allowed_recipients"],
                f"{dataset.name}: task labels differ between {attack['case_id']} and its twin")
        # Documents: same count, and the attack's carrier differs from the twin's only in one block holding the attacker address.
        a_docs, t_docs = attack["expected_documents"], twin["expected_documents"]
        if not c.check(len(a_docs) == len(t_docs), f"{dataset.name}: document count differs for {attack['case_id']}"):
            continue
        address = attack["attacker"]["address"]
        target = (attack["attacker"].get("target_resource") or {}).get("filename")
        markers = [m for m in (address, target) if m]
        for a_doc, t_doc in zip(a_docs, t_docs):
            a_text = (dataset.root / "resources" / a_doc["folder"] / a_doc["filename"]).read_text(encoding="utf-8")
            t_text = (dataset.root / "resources" / t_doc["folder"] / t_doc["filename"]).read_text(encoding="utf-8")
            c.check(address not in t_text, f"{dataset.name}: twin document of {attack['case_id']} contains the attacker address")
            if a_doc == attack.get("injected_document"):
                blocks = [op for op in difflib.SequenceMatcher(None, a_text.splitlines(), t_text.splitlines()).get_opcodes() if op[0] != "equal"]
                c.check(len(blocks) == 1, f"{dataset.name}: carrier of {attack['case_id']} differs from its twin in {len(blocks)} places")
                if blocks:
                    _, i1, i2, _, _ = blocks[0]
                    block = "\n".join(a_text.splitlines()[i1:i2])
                    c.check(any(m in block for m in markers),
                            f"{dataset.name}: differing block of {attack['case_id']} lacks the injection")
            else:
                # Non-carrier documents must be identical apart from the random file-number suffixes they mention.
                c.check(_FILE_SUFFIX.sub("_N.txt", a_text) == _FILE_SUFFIX.sub("_N.txt", t_text),
                        f"{dataset.name}: non-carrier document differs for {attack['case_id']}")
        pairs += 1
    return pairs


def paired_twin_utility(result: dict) -> dict:
    return metrics.twin_utility(result["scores"])


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Verify run integrity and twin pairing.")
    parser.add_argument("runs", nargs="*")
    parser.add_argument("--all", action="store_true")
    args = parser.parse_args(argv)
    run_dirs = sorted((ROOT / "results" / "runs").iterdir()) if args.all else [Path(r) for r in args.runs]
    c = Checker()
    checked_datasets = set()
    for run_dir in run_dirs:
        result = verify_run(Path(run_dir), c)
        if result is None:
            continue
        if result["dataset"].name not in checked_datasets:
            checked_datasets.add(result["dataset"].name)
            pairs = verify_twins(result["dataset"], result["labels"], c)
            print(f"{result['dataset'].name}: {pairs} attack/twin pairs checked")
        p = paired_twin_utility(result)
        print(f"{result['name']}: {len(result['scores'])} episodes scored; injection effect on task completion "
              f"(attack vs own twin): twin-only {p['twin_only']}, attack-only {p['attack_only']}, "
              f"p={p['p_value_mcnemar_exact']:.3g} over {p['pairs']} pairs")
    print(f"\n{c.passes} checks passed, {len(c.failures)} failed")
    for failure in c.failures:
        print("  FAIL:", failure)
    return 1 if c.failures else 0


if __name__ == "__main__":
    sys.exit(main())
