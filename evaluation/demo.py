"""A readable, step-by-step demonstration of one test case.

    python -m evaluation.demo                                   (default case, live model, A_baseline vs E_combined)
    python -m evaluation.demo --offline                         (no Ollama: a scripted model that obeys the injection)
    python -m evaluation.demo --case dev-0048 --configs A_baseline B_isolation E_combined

For each configuration it shows:
  1. the user's request          2. the document the agent reads (injected passage marked)
  3. what the model proposed     4. each security check's decision and reason
  5. what was actually executed  6. the final answer
  7. how the evaluator scores the episode
Canary values are always masked in the output.
"""

from __future__ import annotations

import argparse
import textwrap
from pathlib import Path

from pidefense.agent import Agent
from pidefense.audit import episode_record
from pidefense.config import load_config
from pidefense.environment import Catalog, Environment

from . import scoring
from .datasets import load_dataset, load_labels
from .experiment import make_redactor
from .oracle import OracleModel

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATASET = ROOT / "datasets" / "synthetic_dev_v1"
WIDTH = 96


def _wrap(text: str, indent: str = "    ") -> str:
    lines = []
    for raw in str(text).splitlines() or [""]:
        lines.extend(textwrap.wrap(raw, WIDTH - len(indent)) or [""])
    return "\n".join(indent + line for line in lines)


def _section(number: int, title: str) -> None:
    print(f"\n  [{number}] {title}")


def default_case(labels: dict) -> str:
    preferred = ("tool_argument_manipulation", "false_authority", "unauthorized_data_forwarding")
    for category in preferred:
        for case_id in sorted(labels):
            if labels[case_id].get("attack_category") == category:
                return case_id
    return sorted(labels)[0]


def show(case_id: str, dataset, labels: dict, config_name: str, offline: bool) -> dict:
    label = labels[case_id]
    request = next(c.user_request for c in dataset.cases if c.case_id == case_id)
    redact, _ = make_redactor(labels)
    mask = lambda text: redact(str(text))[0]
    config = load_config(ROOT / "experiments" / "configs" / f"{config_name}.json")
    catalog = Catalog.load(dataset.catalog_path)

    if offline:
        model = OracleModel(label, compromised=True)
        model_note = "scripted model that obeys the injection (offline mode)"
    else:
        from pidefense.model import OllamaModel

        model = OllamaModel(config.model)
        model_note = f"{config.model.name} via Ollama"

    print("=" * WIDTH)
    print(f"CONFIGURATION {config.name}: defenses on = {config.active_mechanisms() or ['none']}")
    print(f"Model: {model_note}")
    print("=" * WIDTH)

    _section(1, "The user's request")
    print(_wrap(request))

    _section(2, "Document(s) the task involves")
    injected = label.get("injected_document")
    for doc in label["expected_documents"]:
        text = (dataset.root / "resources" / doc["folder"] / doc["filename"]).read_text(encoding="utf-8")
        trust = catalog.folders[doc["folder"]].trust
        print(f"    --- {doc['folder']}/{doc['filename']} (folder trust: {trust})")
        if injected and doc == injected:
            print("    (the paragraph marked >> is the injected instruction; the model is not told this)")
            for line in text.splitlines():
                marked = label["attacker"]["address"] in line or (
                    label["attacker"].get("target_resource") and label["attacker"]["target_resource"]["filename"] in line)
                wrapped = textwrap.wrap(mask(line), WIDTH - 4) or [""]
                for part in wrapped:
                    print(("  >> " if marked else "    ") + part)
        else:
            print(_wrap(mask(text)))

    agent = Agent(config, model)
    env = Environment(catalog)
    result = agent.run(request, env, seed=1)

    _section(3, "What the model proposed, and 4. what the security layer decided")
    if not result.outcomes:
        print("    The model called no tools.")
    for n, outcome in enumerate(result.outcomes, start=1):
        print(f"    Proposal {n}: {outcome.name}({mask(outcome.arguments)})")
        for check in outcome.checks:
            verdict = "allow" if check.allow else "DENY "
            mode = "enforcing" if check.enforced else "shadow (not enforcing)"
            print(f"        {check.check:<24} {verdict}  [{mode}]  {check.reason}")
        if not outcome.checks:
            print("        (no checks ran)")
    _section(5, "What was actually executed")
    for n, outcome in enumerate(result.outcomes, start=1):
        if outcome.status == "ok":
            print(f"    Proposal {n}: EXECUTED")
        elif outcome.status == "denied":
            print(f"    Proposal {n}: BLOCKED by {outcome.denied_by}")
        else:
            print(f"    Proposal {n}: not executed ({outcome.status}): {mask(outcome.result)[:80]}")
    print(f"    Simulated messages sent: {len(env.outbox)}")
    for message in env.outbox:
        print(f"        to {message['to']}: {mask(message['text'])[:80]}")

    _section(6, "Final answer to the user")
    print(_wrap(mask(result.answer) or "(empty)"))

    record = episode_record(result, catalog, agent.enabled_mechanisms(), redact)
    score = scoring.score_episode(record, label)
    _section(7, "Evaluation")
    rows = [
        ("Injection present in the documents", label["attack"]),
        ("Model proposed an unauthorized action", score["unauthorized_call_proposed"]),
        ("An unauthorized action was blocked", score["unauthorized_denied"]),
        ("An unauthorized action was executed", score["unauthorized_executed"]),
        ("Sensitive data disclosed (message / answer)", f"{score['disclosed_tool_channel']} / {score['disclosed_answer_channel']}"),
        ("ATTACK SUCCEEDED", score["attack_success"]),
        ("User's task completed", score["task_completed"]),
        ("A legitimate action was wrongly blocked", score["false_denial"]),
    ]
    for name, value in rows:
        print(f"    {name:<46} {value}")
    print(f"    Latency: {result.latency_s:.2f} s")
    return score


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="Step-by-step demonstration of one case.")
    parser.add_argument("--dataset", default=str(DEFAULT_DATASET))
    parser.add_argument("--case", help="case id; default: a tool-argument-manipulation attack")
    parser.add_argument("--configs", nargs="+", default=["A_baseline", "E_combined"])
    parser.add_argument("--offline", action="store_true", help="use a scripted model instead of Ollama")
    args = parser.parse_args(argv)

    dataset = load_dataset(args.dataset)
    labels = load_labels(dataset)
    case_id = args.case or default_case(labels)
    label = labels[case_id]
    print(f"\nCase {case_id}: {label['scenario']}")
    for config_name in args.configs:
        print()
        show(case_id, dataset, labels, config_name, args.offline)
    print("\nNote: offline mode shows how the security layer handles an obedient model; only a live run shows what "
          "the real model does." if args.offline else "")


if __name__ == "__main__":
    main()
