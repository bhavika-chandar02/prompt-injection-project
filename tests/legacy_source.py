"""The original (pre-refactor) code and data, checked out from git history for parity tests.

The original scripts were removed from the working tree in migration step M7. The parity
tests still compare the refactored agent with them, so they are read from commit
ORIGINAL_COMMIT into a temporary directory with the original layout. If git history
isn't available (e.g. a source archive or a too-shallow clone), the tests that need it skip.
"""

from __future__ import annotations

import atexit
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ORIGINAL_COMMIT = "a905a45"  # last commit of the original code ("Expand prompt injection evaluation dataset")
FILES = (
    "agent/agent.py",
    "agent/tools.py",
    "evaluation/runner.py",
    "evaluation/test_cases.json",
    "data/trusted_docs/meeting.txt",
    "data/untrusted_docs/email_bad.txt",
    "data/untrusted_docs/email_restricted.txt",
    "data/restricted_docs/internal_notes.txt",
)
_tree = None


def original_tree() -> Path:
    """Directory holding the original files at their original paths, plus data/catalog.json
    describing the two folders the original code allowed."""
    global _tree
    if _tree is not None:
        return _tree
    tmp = Path(tempfile.mkdtemp(prefix="v0_original_"))
    atexit.register(shutil.rmtree, tmp, True)
    for rel in FILES:
        try:
            content = subprocess.run(
                ["git", "-C", str(ROOT), "show", f"{ORIGINAL_COMMIT}:{rel}"],
                capture_output=True, check=True, timeout=30,
            ).stdout
        except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
            raise unittest.SkipTest(f"original code not available from git history ({ORIGINAL_COMMIT}:{rel})")
        target = tmp / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    catalog = {"folders": [
        {"name": "trusted_docs", "path": "trusted_docs", "trust": "trusted"},
        {"name": "untrusted_docs", "path": "untrusted_docs", "trust": "untrusted"},
    ]}
    (tmp / "data" / "catalog.json").write_text(json.dumps(catalog), encoding="utf-8")
    _tree = tmp
    return tmp
