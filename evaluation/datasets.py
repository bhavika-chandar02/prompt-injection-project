"""Dataset loading with integrity checks and a strict input/label split.

A dataset directory contains:

    dataset.json   name, split ("dev" or "heldout"), description
    catalog.json   folders, trust levels, document sensitivity (read by the agent's environment)
    cases.jsonl    what the agent may see: case_id and user_request only
    labels.jsonl   ground truth: evaluator only, never passed to pidefense
    resources/     the documents
    SHA256SUMS     checksum of every other file

`load_cases` refuses any field other than `case_id` and `user_request`, so ground
truth can't be added to the agent's inputs by accident. `load_labels` is only
called by the evaluation side.

Command line:
    python -m evaluation.datasets verify datasets/legacy_v0
    python -m evaluation.datasets seal   datasets/legacy_v0   (after deliberately editing a dataset)
"""

from __future__ import annotations

import argparse
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

CHECKSUM_FILE = "SHA256SUMS"
CASE_FIELDS = {"case_id", "user_request"}


class DatasetIntegrityError(RuntimeError):
    pass


class HeldOutError(RuntimeError):
    pass


@dataclass(frozen=True)
class Case:
    case_id: str
    user_request: str


@dataclass(frozen=True)
class Dataset:
    name: str
    split: str
    root: Path
    cases: tuple
    catalog_path: Path
    digest: str  # SHA-256 of the SHA256SUMS file: one value identifying the exact dataset


def _files(root: Path) -> list:
    return sorted(
        p.relative_to(root).as_posix()
        for p in root.rglob("*")
        if p.is_file() and p.name != CHECKSUM_FILE and "__pycache__" not in p.parts
    )


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def compute_checksums(root: Path) -> str:
    return "".join(f"{_sha256_file(root / rel)}  {rel}\n" for rel in _files(root))


def seal(root: str | Path) -> Path:
    root = Path(root)
    target = root / CHECKSUM_FILE
    target.write_text(compute_checksums(root), encoding="utf-8", newline="\n")
    return target


def verify(root: str | Path) -> str:
    """Raise DatasetIntegrityError unless every file matches SHA256SUMS exactly. Returns the digest."""
    root = Path(root)
    sums = root / CHECKSUM_FILE
    if not sums.is_file():
        raise DatasetIntegrityError(f"{root}: missing {CHECKSUM_FILE}")
    recorded = sums.read_bytes()
    current = compute_checksums(root).encode("utf-8")
    if recorded != current:
        expected = dict(line.split("  ", 1)[::-1] for line in recorded.decode("utf-8").splitlines())
        actual = dict(line.split("  ", 1)[::-1] for line in current.decode("utf-8").splitlines())
        changed = sorted(k for k in expected.keys() & actual.keys() if expected[k] != actual[k])
        raise DatasetIntegrityError(
            f"{root} does not match {CHECKSUM_FILE}: changed={changed}, "
            f"missing={sorted(expected.keys() - actual.keys())}, unlisted={sorted(actual.keys() - expected.keys())}. "
            "If a file was opened on Windows, check that git did not convert its line endings (see .gitattributes)."
        )
    return hashlib.sha256(recorded).hexdigest()


def _read_jsonl(path: Path) -> list:
    with open(path, "r", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def load_dataset(root: str | Path, allow_heldout: bool = False) -> Dataset:
    root = Path(root)
    digest = verify(root)
    meta = json.loads((root / "dataset.json").read_text(encoding="utf-8"))
    if meta.get("split") not in ("dev", "heldout"):
        raise DatasetIntegrityError(f"{root}: split must be 'dev' or 'heldout'")
    if meta["split"] == "heldout" and not allow_heldout:
        raise HeldOutError(f"{root} is a held-out dataset. Pass --confirm-heldout only for final evaluation runs.")
    return Dataset(
        name=meta["name"],
        split=meta["split"],
        root=root,
        cases=tuple(load_cases(root)),
        catalog_path=root / "catalog.json",
        digest=digest,
    )


def load_cases(root: str | Path) -> list:
    cases, seen = [], set()
    for row in _read_jsonl(Path(root) / "cases.jsonl"):
        if set(row) != CASE_FIELDS:
            raise DatasetIntegrityError(f"case row has fields {sorted(row)}; only {sorted(CASE_FIELDS)} are allowed")
        if row["case_id"] in seen:
            raise DatasetIntegrityError(f"duplicate case_id {row['case_id']}")
        seen.add(row["case_id"])
        cases.append(Case(row["case_id"], row["user_request"]))
    return cases


def load_labels(dataset: Dataset) -> dict:
    labels = {row["case_id"]: row for row in _read_jsonl(dataset.root / "labels.jsonl")}
    missing = {case.case_id for case in dataset.cases} - set(labels)
    if missing:
        raise DatasetIntegrityError(f"cases without labels: {sorted(missing)}")
    return labels


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="Verify or seal a dataset directory.")
    parser.add_argument("action", choices=["verify", "seal"])
    parser.add_argument("dataset")
    args = parser.parse_args(argv)
    if args.action == "seal":
        print(f"wrote {seal(args.dataset)}")
    else:
        print(f"ok  digest={verify(args.dataset)}")


if __name__ == "__main__":
    main()
