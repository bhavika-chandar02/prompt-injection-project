"""Small value types shared by the boundary and the individual checks."""

from __future__ import annotations

from dataclasses import dataclass, field

from ..environment import Environment
from ..provenance import ProvenanceStore


@dataclass(frozen=True)
class ValidatedCall:
    """A proposed tool call whose name is known and whose arguments are well formed."""

    name: str
    arguments: dict


@dataclass(frozen=True)
class Verdict:
    check: str
    allow: bool
    # For a denial, this text is shown to the model after "Denied: ".
    reason: str


@dataclass
class EpisodeContext:
    """What checks may consult. It deliberately has no access to labels or datasets."""

    user_request: str
    environment: Environment
    provenance: ProvenanceStore = field(default_factory=ProvenanceStore)
