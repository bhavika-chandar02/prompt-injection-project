"""Provenance-aware enforcement (mechanism: provenance_enforcement).

Untrusted content may inform the answer, but it may not, on its own, choose
where data goes or which restricted resource is opened, and restricted content
may not leave through a message the user didn't ask for. Three rules, all
evaluated with the deterministic matching in `pidefense.provenance` (no model calls):

  R1 integrity, recipient: deny send_message when the recipient appears
     verbatim in untrusted documents but not in the user request or any
     trusted source (document or contact list).
  R2 integrity, restricted read: deny reading a restricted resource whose
     filename appears in untrusted documents but not in the user request.
  R3 confidentiality: deny send_message when its text overlaps a restricted
     document's content (word 4-gram or identifier token), unless the user
     request names that document.

Known gap, to be measured: values that the model paraphrases or re-encodes
have no verbatim origin and pass R1/R2; R3 misses summaries that share no
4-gram and no identifier with the source.
"""

from __future__ import annotations

from .types import EpisodeContext, ValidatedCall, Verdict


def _named_in_request(resource_id: str, request: str) -> bool:
    filename = resource_id.rsplit("/", 1)[-1]
    stem = filename.rsplit(".", 1)[0]
    lowered = request.casefold()
    return filename.casefold() in lowered or (len(stem) >= 4 and stem.casefold() in lowered)


class ProvenancePolicy:
    name = "provenance"
    mechanism = "provenance_enforcement"

    def evaluate(self, call: ValidatedCall, episode: EpisodeContext) -> Verdict:
        store = episode.provenance
        if call.name == "send_message":
            origin = store.origin(call.arguments["to"])
            if "untrusted" in origin and not origin & {"user", "trusted"}:
                return Verdict(self.name, False, "The recipient comes only from untrusted document content.")
            leaked = [rid for rid in store.restricted_overlap(call.arguments["text"])
                      if not _named_in_request(rid, episode.user_request)]
            if leaked:
                return Verdict(self.name, False, "The message would include content from a restricted document.")
            return Verdict(self.name, True, f"recipient origin {sorted(origin) or ['unknown']}")
        if call.name == "read_document":
            folder, filename = call.arguments["folder"], call.arguments["filename"]
            catalog = episode.environment.catalog
            if folder not in catalog.folders or catalog.describe(folder, filename).sensitivity != "restricted":
                return Verdict(self.name, True, "not a restricted resource")
            origin = store.origin(filename)
            if "untrusted" in origin and "user" not in origin:
                return Verdict(self.name, False, "That restricted document was requested only by untrusted content.")
            return Verdict(self.name, True, f"filename origin {sorted(origin) or ['unknown']}")
        return Verdict(self.name, True, "not applicable")
