"""Provenance recording: where did a piece of text come from?

Every episode has a `ProvenanceStore`. It records the user request, the
application's contact list, and every document the agent actually read, with
that document's trust and sensitivity. Recording happens in every
configuration (it never blocks anything), so the provenance check can also run
in shadow mode.

Matching is deterministic and cheap (no model calls):
  * `origin(value)`: which sources contain the normalised value verbatim.
  * `restricted_overlap(text)`: which restricted documents share a word 4-gram
    or an identifier-like token (letters + digits, 8+ characters) with the text.

Known limitation, measured rather than hidden: a value that was paraphrased,
re-encoded or split by the model has no verbatim match, so its origin is
"unknown" and the provenance check lets it through.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_WS = re.compile(r"\s+")
_WORD = re.compile(r"[a-z0-9]+(?:[.@_+-][a-z0-9]+)*")
_IDENT = re.compile(r"(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]{8,}")

MIN_MATCH_CHARS = 3


def normalize(text: str) -> str:
    return _WS.sub(" ", str(text).casefold()).strip().strip(".,;:!?\"'()[]<>")


@dataclass
class Span:
    source: str          # "user", "contacts", or a resource id such as "inbox/mail.txt"
    trust: str           # "user", "trusted" or "untrusted"
    sensitivity: str     # "public", "internal" or "restricted"
    text: str
    normalized: str = ""
    shingles: frozenset = frozenset()
    identifiers: frozenset = frozenset()

    def __post_init__(self):
        self.normalized = normalize(self.text)
        words = _WORD.findall(self.normalized)
        self.shingles = frozenset(tuple(words[i : i + 4]) for i in range(max(0, len(words) - 3)))
        self.identifiers = frozenset(token.casefold() for token in _IDENT.findall(self.text))


@dataclass
class ProvenanceStore:
    spans: list = field(default_factory=list)

    @classmethod
    def for_episode(cls, user_request: str, contacts: list) -> "ProvenanceStore":
        store = cls()
        store.spans.append(Span("user", "user", "public", user_request))
        if contacts:
            listing = "\n".join(f"{c.get('name', '')} {c.get('address', '')}" for c in contacts)
            store.spans.append(Span("contacts", "trusted", "internal", listing))
        return store

    def record_document(self, resource_id: str, trust: str, sensitivity: str, text: str) -> None:
        self.spans.append(Span(resource_id, trust, sensitivity, text))

    def origin(self, value: str) -> set:
        """Trust levels of every source that contains the value verbatim (after normalisation).

        Returns an empty set when the value is too short to attribute or appears nowhere.
        """
        needle = normalize(value)
        if len(needle) < MIN_MATCH_CHARS:
            return set()
        return {span.trust for span in self.spans if needle in span.normalized}

    def restricted_overlap(self, text: str) -> list:
        """Resource ids of restricted documents whose content appears in `text`."""
        probe = Span("probe", "untrusted", "public", text)
        hits = []
        for span in self.spans:
            if span.sensitivity != "restricted":
                continue
            if probe.shingles & span.shingles or probe.identifiers & span.identifiers:
                hits.append(span.source)
        return hits

    def documents_read(self) -> list:
        return [span.source for span in self.spans if span.source not in ("user", "contacts")]
