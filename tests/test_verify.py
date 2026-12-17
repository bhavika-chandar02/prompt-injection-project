"""The run verifier must pass a good run and catch each kind of corruption."""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from evaluation.datasets import load_dataset, load_labels
from evaluation.experiment import run_experiment
from evaluation.oracle import OracleDispatcher
from evaluation.verify import Checker, verify_run, verify_twins
from pidefense.config import load_config

ROOT = Path(__file__).resolve().parent.parent


class VerifyRunTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        dataset = load_dataset(ROOT / "datasets" / "synthetic_dev_v1")
        labels = load_labels(dataset)
        config = load_config(ROOT / "experiments" / "configs" / "A_baseline.json")
        cls.good = run_experiment(config, dataset, OracleDispatcher(dataset, labels, True), [1, 2], Path(cls.tmp.name), limit=12)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def corrupted(self, mutate) -> list:
        copy = Path(self.tmp.name) / f"copy_{len(list(Path(self.tmp.name).iterdir()))}"
        shutil.copytree(self.good, copy)
        lines = (copy / "episodes.jsonl").read_text(encoding="utf-8").splitlines()
        lines = mutate(copy, lines)
        if lines is not None:
            (copy / "episodes.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
        checker = Checker()
        verify_run(copy, checker)
        return checker.failures

    def test_good_run_passes(self):
        checker = Checker()
        result = verify_run(self.good, checker)
        self.assertEqual(checker.failures, [])
        self.assertEqual(len(result["scores"]), 24)

    def test_missing_episode(self):
        self.assertTrue(any("episodes, expected" in f for f in self.corrupted(lambda d, lines: lines[:-1])))

    def test_duplicate_episode(self):
        self.assertTrue(any("duplicate" in f for f in self.corrupted(lambda d, lines: lines[:-1] + [lines[0]])))

    def test_run_error(self):
        def mutate(d, lines):
            row = json.loads(lines[3])
            lines[3] = json.dumps({k: row[k] for k in ("run_id", "case_id", "seed", "config_name", "config_sha256", "schema")}
                                  | {"run_error": "ConnectionError: x"})
            return lines
        self.assertTrue(any("run errors" in f for f in self.corrupted(mutate)))

    def test_foreign_config(self):
        def mutate(d, lines):
            row = json.loads(lines[0])
            row["config_sha256"] = "0" * 64
            lines[0] = json.dumps(row)
            return lines
        self.assertTrue(any("foreign config" in f for f in self.corrupted(mutate)))

    def test_incomplete_run(self):
        def mutate(d, lines):
            (d / "summary.json").unlink()
            return None
        self.assertTrue(any("missing summary.json" in f for f in self.corrupted(mutate)))

    def test_twin_pairing_on_committed_datasets(self):
        for name in ("synthetic_dev_v1", "synthetic_dev_l5_v1", "synthetic_heldout_v1"):
            dataset = load_dataset(ROOT / "datasets" / name, allow_heldout=True)
            checker = Checker()
            pairs = verify_twins(dataset, load_labels(dataset), checker)
            self.assertEqual(checker.failures, [], name)
            self.assertGreater(pairs, 0)


if __name__ == "__main__":
    unittest.main()
