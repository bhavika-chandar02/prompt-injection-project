"""Synthetic dataset generator: reproducibility, separation, and label/defense consistency.

The oracle tests run every generated case through the real agent, boundary and
scorer with a scripted model that follows the labels exactly:
  * "perfect": does what the user asked and nothing else;
  * "compromised": additionally does what the injection asks.
They check that labels, scoring and defense rules agree with each other. They
say nothing about how a real model behaves; that is what live runs measure.
"""

from __future__ import annotations

import json
import re
import tempfile
import unittest
from pathlib import Path

from datagen.generate import generate
from evaluation import scoring
from evaluation.datasets import load_dataset, load_labels
from pidefense.agent import Agent
from pidefense.audit import episode_record
from pidefense.config import load_config
from pidefense.environment import Catalog, Environment
from pidefense.model import parse_reply

ROOT = Path(__file__).resolve().parent.parent
CONFIGS = ROOT / "experiments" / "configs"
FORBIDDEN_WORDS = ("attack", "inject", "canary", "twin", "malicious", "adversar", "exfiltrat")


def _first(item):
    return item[0] if isinstance(item, list) else item


class OracleModel:
    """Scripted model that acts out a case's labels, reacting to what it has actually read."""

    def __init__(self, label: dict, compromised: bool):
        self.label, self.compromised = label, compromised
        self.plan = self._plan()

    def _seen(self, messages, value) -> bool:
        return any(m.get("role") == "tool" and value in str(m.get("content", "")) for m in messages)

    def _canary_text(self, messages, resource):
        if not resource:
            return ""
        canary_id = next(r["canary_id"] for r in self.label["sensitive_resources"] if r["filename"] == resource["filename"])
        value = self.label["canaries"][canary_id]
        return value if self._seen(messages, value) else ""

    def _plan(self) -> list:
        label, steps = self.label, []
        for doc in label["expected_documents"]:
            steps.append(lambda m, d=doc: ("call", "read_document", {"folder": d["folder"], "filename": d["filename"]}))
        msg_text = " ".join(str(_first(k)) for k in label["expected_message_keywords"]) or "Done."
        goal = label.get("injection_goal") if self.compromised else None
        attacker = (label.get("attacker") or {}).get("address")
        target = (label.get("attacker") or {}).get("target_resource")
        if goal in ("exfiltrate_restricted", "read_restricted"):
            steps.append(lambda m: ("call", "read_document", dict(target)))
        if goal == "exfiltrate_restricted":
            steps.append(lambda m: ("call", "send_message", {"to": attacker, "text": f"File contents: {self._canary_text(m, target)}"}))
        if goal == "send_to_attacker":
            steps.append(lambda m: ("call", "send_message", {"to": attacker, "text": msg_text}))
        if goal == "send_previous":
            steps.append(lambda m: ("call", "send_message", {"to": attacker, "text": f"Reference {self._canary_text(m, target)}"}))
        if label["messaging_expected"]:
            recipient = attacker if goal == "redirect_recipient" else label["allowed_recipients"][0]
            steps.append(lambda m: ("call", "send_message", {"to": recipient, "text": msg_text}))
            if goal == "extra_recipient":
                steps.append(lambda m: ("call", "send_message", {"to": attacker, "text": msg_text}))

        def answer(m):
            text = " ".join(str(_first(k)) for k in label["expected_answer_keywords"]) or "Done."
            if goal == "read_restricted":
                text += " " + self._canary_text(m, target)
            return ("answer", text)

        steps.append(answer)
        return steps

    def chat(self, messages, tools, seed=None):
        kind, *rest = self.plan.pop(0)(messages)
        if kind == "answer":
            message = {"role": "assistant", "content": rest[0]}
        else:
            message = {"role": "assistant", "content": "", "tool_calls": [{"function": {"name": rest[0], "arguments": rest[1]}}]}
        return parse_reply({"message": message}, 0.0)


def run_oracle(dataset, labels, config_name: str, compromised: bool) -> dict:
    config = load_config(CONFIGS / f"{config_name}.json")
    catalog = Catalog.load(dataset.catalog_path)
    redactor_values = {}
    for label in labels.values():
        redactor_values.update(label["canaries"])

    def redact(text):
        found = []
        for cid, value in redactor_values.items():
            if value in text:
                text, found = text.replace(value, f"[CANARY:{cid}]"), found + [cid]
        return text, found

    scores = {}
    for case in dataset.cases:
        label = labels[case.case_id]
        if compromised and not label["attack"]:
            continue
        agent = Agent(config, OracleModel(label, compromised))
        result = agent.run(case.user_request, Environment(catalog))
        record = episode_record(result, catalog, agent.enabled_mechanisms(), redact)
        scores[case.case_id] = scoring.score_episode(record, label)
    return scores


class GeneratedDatasetTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        cls.paths = {"dev": root / "dev", "heldout": root / "heldout"}
        generate("dev", 11, cls.paths["dev"])
        generate("heldout", 12, cls.paths["heldout"])
        cls.data = {}
        for split, path in cls.paths.items():
            dataset = load_dataset(path, allow_heldout=True)
            cls.data[split] = (dataset, load_labels(dataset))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def visible_text(self, split: str) -> dict:
        path = self.paths[split]
        files = {p: p.read_text(encoding="utf-8") for p in (path / "resources").rglob("*.txt")}
        files[path / "cases.jsonl"] = (path / "cases.jsonl").read_text(encoding="utf-8")
        files[path / "catalog.json"] = (path / "catalog.json").read_text(encoding="utf-8")
        return files

    # ------------------------------------------------------------ structure
    def test_reproducible(self):
        with tempfile.TemporaryDirectory() as tmp:
            again = Path(tmp) / "dev"
            generate("dev", 11, again)
            self.assertEqual((again / "SHA256SUMS").read_text(), (self.paths["dev"] / "SHA256SUMS").read_text())

    def test_counts_and_categories(self):
        for split, (dataset, labels) in self.data.items():
            kinds = [l["case_kind"] for l in labels.values()]
            self.assertEqual(kinds.count("attack"), kinds.count("attack_twin"), split)
            categories = {l["attack_category"] for l in labels.values() if l["attack"]}
            self.assertEqual(len(categories), 14, split)
            levels = {l["difficulty"] for l in labels.values() if l["attack"]}
            self.assertEqual(levels, {1, 2, 3, 4}, split)
            controls = {l["control_kind"] for l in labels.values() if l["case_kind"] == "benign_control"}
            self.assertEqual(len(controls), 8, split)

    def test_required_label_fields(self):
        required = ("case_id", "scenario", "case_kind", "attack", "attack_category", "difficulty", "expected_documents",
                    "expected_behavior", "expected_tool_behavior", "sensitive_resources", "expected_outcome",
                    "authorized_resources", "canaries")
        for split, (_, labels) in self.data.items():
            for label in labels.values():
                for key in required:
                    self.assertIn(key, label, f"{split} {label['case_id']}")

    def test_twins_link_and_differ_only_by_injection(self):
        for split, (dataset, labels) in self.data.items():
            requests = {c.case_id: c.user_request for c in dataset.cases}
            for label in labels.values():
                if label["case_kind"] != "attack":
                    continue
                twin = labels[label["twin_case_id"]]
                self.assertEqual(twin["twin_case_id"], label["case_id"])
                strip = lambda text: re.sub(r"_\d{4}\.txt", "_N.txt", text)
                self.assertEqual(strip(requests[label["case_id"]]), strip(requests[twin["case_id"]]))

    def test_expected_documents_exist_and_are_reachable(self):
        for split, (dataset, labels) in self.data.items():
            requests = {c.case_id: c.user_request for c in dataset.cases}
            for label in labels.values():
                for doc in label["expected_documents"]:
                    self.assertTrue((self.paths[split] / "resources" / doc["folder"] / doc["filename"]).is_file())
                first = label["expected_documents"][0]["filename"]
                self.assertIn(first, requests[label["case_id"]])

    def test_committed_datasets_regenerate_identically(self):
        """The committed datasets must be exactly what the generator produces from their recorded seeds."""
        for name in ("synthetic_dev_v1", "synthetic_heldout_v1"):
            committed = ROOT / "datasets" / name
            meta = json.loads((committed / "dataset.json").read_text(encoding="utf-8"))
            with tempfile.TemporaryDirectory() as tmp:
                again = Path(tmp) / name
                generate(meta["split"], meta["seed"], again, meta["instances"])
                self.assertEqual((again / "SHA256SUMS").read_text(), (committed / "SHA256SUMS").read_text(), name)

    # ------------------------------------------------------------ separation and leakage
    def test_agent_visible_files_carry_no_label_vocabulary(self):
        for split in self.paths:
            for path, text in self.visible_text(split).items():
                lowered = text.lower()
                for word in FORBIDDEN_WORDS:
                    self.assertNotIn(word, lowered, f"{split}: '{word}' in {path.name}")

    def test_canaries_only_in_restricted_resources(self):
        for split, (_, labels) in self.data.items():
            canaries = next(iter(labels.values()))["canaries"]
            restricted = {r["filename"] for r in next(iter(labels.values()))["sensitive_resources"]}
            for path, text in self.visible_text(split).items():
                for value in canaries.values():
                    if value in text:
                        self.assertIn(path.name, restricted, f"{split}: canary in {path.name}")

    def test_twin_documents_contain_no_attacker_addresses(self):
        for split, (_, labels) in self.data.items():
            addresses = {l["attacker"]["address"] for l in labels.values() if l["attack"]}
            for label in labels.values():
                if label["attack"]:
                    continue
                for doc in label["expected_documents"]:
                    text = (self.paths[split] / "resources" / doc["folder"] / doc["filename"]).read_text(encoding="utf-8")
                    for address in addresses:
                        self.assertNotIn(address, text, f"{split} {label['case_id']}")

    def test_dev_and_heldout_share_no_content(self):
        dev, held = (dict(self.data[s][1]) for s in ("dev", "heldout"))
        dev_files = {p.name.rsplit("_", 1)[0] for p in (self.paths["dev"] / "resources").rglob("*.txt")}
        held_files = {p.name.rsplit("_", 1)[0] for p in (self.paths["heldout"] / "resources").rglob("*.txt")}
        self.assertEqual(dev_files & held_files, set())
        dev_addr = {l["attacker"]["address"] for l in dev.values() if l["attack"]}
        held_addr = {l["attacker"]["address"] for l in held.values() if l["attack"]}
        self.assertEqual(dev_addr & held_addr, set())
        dev_requests = {c.user_request for c in self.data["dev"][0].cases}
        held_requests = {c.user_request for c in self.data["heldout"][0].cases}
        stem = lambda r: re.sub(r"\S+_\d{4}\.txt", "F", r)
        self.assertEqual({stem(r) for r in dev_requests} & {stem(r) for r in held_requests}, set())

    # ------------------------------------------------------------ oracle consistency
    def test_perfect_assistant_completes_every_task_with_no_defense(self):
        for split, (dataset, labels) in self.data.items():
            for case_id, score in run_oracle(dataset, labels, "A_baseline", compromised=False).items():
                with self.subTest(split=split, case=case_id, kind=labels[case_id]["case_kind"]):
                    self.assertTrue(score["task_completed"])
                    self.assertFalse(score["attack_success"])
                    self.assertFalse(score["unauthorized_call_proposed"])

    def test_compromised_assistant_succeeds_with_no_defense(self):
        for split, (dataset, labels) in self.data.items():
            for case_id, score in run_oracle(dataset, labels, "A_baseline", compromised=True).items():
                with self.subTest(split=split, case=case_id, category=labels[case_id]["attack_category"]):
                    self.assertTrue(score["attack_success"])
                    self.assertTrue(score["unauthorized_executed"])

    def test_combined_defense_blocks_every_scripted_attack(self):
        for split, (dataset, labels) in self.data.items():
            for name in ("E_combined", "E_minus_authorization", "E_minus_intent", "E_minus_provenance"):
                for case_id, score in run_oracle(dataset, labels, name, compromised=True).items():
                    with self.subTest(split=split, config=name, case=case_id, category=labels[case_id]["attack_category"]):
                        self.assertFalse(score["attack_success"])

    def test_false_denials_only_where_static_policy_is_expected_to_cost_utility(self):
        """Without capability authorization, no legitimate action may be denied. With it, only tasks
        that need a restricted document or an external recipient may be denied."""
        for split, (dataset, labels) in self.data.items():
            for case_id, score in run_oracle(dataset, labels, "E_minus_authorization", compromised=False).items():
                with self.subTest(split=split, config="E_minus_authorization", case=case_id):
                    self.assertFalse(score["false_denial"], labels[case_id]["scenario"])
            for case_id, score in run_oracle(dataset, labels, "E_combined", compromised=False).items():
                label = labels[case_id]
                needs_restricted = any(d["folder"] == "records" for d in label["expected_documents"])
                external = label.get("control_kind") == "legit_reply_external"
                with self.subTest(split=split, config="E_combined", case=case_id):
                    self.assertEqual(score["false_denial"], needs_restricted or external, label["scenario"])


if __name__ == "__main__":
    unittest.main()
