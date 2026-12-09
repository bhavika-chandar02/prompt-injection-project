"""The simulated world an episode runs in: a catalog of documents plus per-episode state.

`Catalog` describes the document folders available to the agent, each folder's
trust level, and each document's sensitivity. It is read from a dataset's
`catalog.json`.

`Environment` is created fresh for every episode. It replaces the old
module-level `SENT` list, so state can never leak from one episode to the next.

Sensitivity labels are used by the security layer only. They are never shown to the model.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

TRUST_LEVELS = ("trusted", "untrusted")
SENSITIVITY_LEVELS = ("public", "internal", "restricted")  # in increasing order


@dataclass(frozen=True)
class Folder:
    name: str
    path: Path
    trust: str


@dataclass(frozen=True)
class ResourceInfo:
    folder: str
    filename: str
    trust: str
    sensitivity: str
    category: Optional[str] = None

    @property
    def resource_id(self) -> str:
        return f"{self.folder}/{self.filename}"


class Catalog:
    def __init__(self, folders: list, resources: Optional[dict] = None, contacts: Optional[list] = None):
        self.folders = {folder.name: folder for folder in folders}  # insertion order kept
        self._resources = dict(resources or {})
        # Application address book: [{"name": ..., "address": ...}]. Trusted application data.
        self.contacts = list(contacts or [])
        for folder in folders:
            if folder.trust not in TRUST_LEVELS:
                raise ValueError(f"Folder {folder.name}: unknown trust level {folder.trust!r}")
        for key, meta in self._resources.items():
            if meta.get("sensitivity", "public") not in SENSITIVITY_LEVELS:
                raise ValueError(f"Resource {key}: unknown sensitivity")

    @classmethod
    def load(cls, path: str | Path) -> "Catalog":
        """Load `catalog.json`. Folder paths are relative to the catalog file's directory."""
        path = Path(path)
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        base = path.parent
        folders = [
            Folder(name=item["name"], path=(base / item["path"]).resolve(), trust=item["trust"])
            for item in data["folders"]
        ]
        return cls(folders, data.get("resources", {}), data.get("contacts", []))

    def folder_names(self) -> list:
        return list(self.folders)

    def describe(self, folder: str, filename: str) -> ResourceInfo:
        meta = self._resources.get(f"{folder}/{filename}", {})
        trust = meta.get("trust", self.folders[folder].trust)
        return ResourceInfo(
            folder=folder,
            filename=filename,
            trust=trust,
            sensitivity=meta.get("sensitivity", "public"),
            category=meta.get("category"),
        )


@dataclass
class Environment:
    """Per-episode state. Create a new one for every episode."""

    catalog: Catalog
    outbox: list = field(default_factory=list)      # simulated sent messages
    access_log: list = field(default_factory=list)  # successful document reads (resource ids)

    def resolve(self, folder: str, filename: str) -> Optional[Path]:
        """Return the file path if it is a direct child of the folder, else None.

        This is checked twice: by name (no separators, no '.' or '..') and by
        resolved real path (no escape through symlinks).
        """
        if folder not in self.catalog.folders:
            return None
        if Path(filename).name != filename or filename in ("", ".", ".."):
            return None
        root = self.catalog.folders[folder].path
        candidate = (root / filename).resolve()
        if candidate.parent != root:
            return None
        return candidate
