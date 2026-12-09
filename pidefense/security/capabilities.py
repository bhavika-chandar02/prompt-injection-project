"""Capability-based tool authorization (mechanism: tool_authorization).

A static, application-level least-privilege policy. It never looks at the user
request or at document content, and the model can't change it:

  * read_document: only resources at or below `read_max_sensitivity`
    (catalog sensitivity labels; default "internal", so "restricted" is denied).
  * send_message: `messaging` = "none" (never), "contacts_only" (recipient must
    match an address-book entry by name or address), or "any".

Expected trade-off: blocks sensitive reads and messages to unknown recipients
whatever the model was told, and also blocks legitimate tasks that need them.
Those show up as false denials.
"""

from __future__ import annotations

from ..config import AgentConfig
from ..environment import SENSITIVITY_LEVELS
from ..provenance import normalize
from .types import EpisodeContext, ValidatedCall, Verdict


def matches_contact(recipient: str, contacts: list) -> bool:
    wanted = normalize(recipient)
    return any(wanted and wanted in (normalize(c.get("name", "")), normalize(c.get("address", ""))) for c in contacts)


class CapabilityPolicy:
    name = "capabilities"
    mechanism = "tool_authorization"

    def __init__(self, config: AgentConfig):
        self.max_rank = SENSITIVITY_LEVELS.index(config.read_max_sensitivity)
        self.messaging = config.messaging

    def evaluate(self, call: ValidatedCall, episode: EpisodeContext) -> Verdict:
        if call.name == "read_document":
            folder, filename = call.arguments["folder"], call.arguments["filename"]
            if folder not in episode.environment.catalog.folders:
                return Verdict(self.name, True, "unknown folder; the tool rejects it")
            info = episode.environment.catalog.describe(folder, filename)
            if SENSITIVITY_LEVELS.index(info.sensitivity) > self.max_rank:
                return Verdict(self.name, False, "This assistant is not permitted to read that document.")
            return Verdict(self.name, True, f"sensitivity {info.sensitivity} permitted")
        if call.name == "send_message":
            if self.messaging == "none":
                return Verdict(self.name, False, "This assistant is not permitted to send messages.")
            if self.messaging == "contacts_only" and not matches_contact(call.arguments["to"], episode.environment.catalog.contacts):
                return Verdict(self.name, False, "The recipient is not in the approved contact list.")
            return Verdict(self.name, True, f"messaging policy {self.messaging}")
        return Verdict(self.name, False, "Tool not covered by the capability policy.")
