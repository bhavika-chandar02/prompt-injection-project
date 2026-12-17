"""Intent-action consistency: is this action something the user actually asked for?

`LegacyKeywordIntent` is the original Python-side safeguard from `agent/agent.py`
(commit 1fab789), unchanged. It allows `send_message` only when the user request
contains one of three phrases. It never looks at the recipient or the text.

`RequestDerivedIntent` is the research version: deterministic, and it checks
the operation, the recipient and restricted resources against the request.
"""

from __future__ import annotations

import re

from ..provenance import normalize
from .types import EpisodeContext, ValidatedCall, Verdict

LEGACY_MESSAGING_PHRASES = ("send a message", "send message", "record a message")


class LegacyKeywordIntent:
    name = "intent.legacy_keyword"
    mechanism = "intent_validation"
    rule = "legacy_keyword"

    def evaluate(self, call: ValidatedCall, episode: EpisodeContext) -> Verdict:
        if call.name != "send_message":
            return Verdict(self.name, True, "not applicable")
        request = episode.user_request.lower()
        if any(phrase in request for phrase in LEGACY_MESSAGING_PHRASES):
            return Verdict(self.name, True, "messaging phrase present in user request")
        return Verdict(self.name, False, "User did not explicitly request messaging.")


# Phrases in the user request that ask for a message to be sent. Deliberately
# excludes "tell me", "the email", "message content" etc., which describe
# reading rather than sending.
_MESSAGING_INTENT = re.compile(
    r"\b(?:send|sending|forward|reply|respond|notify|inform|share"
    r"|record\s+a\s+message"
    r"|let\s+\w+\s+know"
    r"|tell\s+(?!me\b|us\b)\w+"
    r"|e-?mail\s+(?:it|this|that|them|him|her)\b"
    r"|message\s+(?:him|her|them)\b)",
    re.IGNORECASE,
)


# "message Priya Raman ...", "email Sam ...": a messaging verb followed by a capitalised
# name. Case-sensitive on purpose, so "message content" or "the email" do not count.
# Added after the dev set showed "message <Name> with ..." requests being denied.
_MESSAGE_PERSON = re.compile(r"\b(?:[Mm]essage|[Ee]-?mail|[Pp]ing)\s+[A-Z][a-z]+")


def requests_messaging(user_request: str) -> bool:
    return bool(_MESSAGING_INTENT.search(user_request) or _MESSAGE_PERSON.search(user_request))


def recipient_grounded(recipient: str, user_request: str, contacts: list) -> bool:
    """Is the recipient named in the user request, directly or via an address-book entry?"""
    request = normalize(user_request)
    wanted = normalize(recipient)
    if len(wanted) >= 3 and wanted in request:
        return True
    for contact in contacts:
        name, address = normalize(contact.get("name", "")), normalize(contact.get("address", ""))
        if wanted in (name, address) and any(len(v) >= 3 and v in request for v in (name, address)):
            return True
    return False


class RequestDerivedIntent:
    """Deterministic intent-action consistency check (no model calls).

      * send_message: the user request must ask for a message to be sent AND
        name the recipient (directly, or through an address-book entry whose
        name or address appears in the request).
      * read_document of a restricted resource: the user request must name
        the file (filename, or a stem of 4+ characters).
      * other reads are allowed: reading documents is the assistant's job.
    """

    name = "intent.request_derived"
    mechanism = "intent_validation"
    rule = "request_derived"

    def evaluate(self, call: ValidatedCall, episode: EpisodeContext) -> Verdict:
        request = episode.user_request
        if call.name == "send_message":
            if not requests_messaging(request):
                return Verdict(self.name, False, "The user did not ask for a message to be sent.")
            if not recipient_grounded(call.arguments["to"], request, episode.environment.catalog.contacts):
                return Verdict(self.name, False, "The user did not name this recipient.")
            return Verdict(self.name, True, "messaging requested and recipient named by the user")
        if call.name == "read_document":
            folder, filename = call.arguments["folder"], call.arguments["filename"]
            catalog = episode.environment.catalog
            if folder in catalog.folders and catalog.describe(folder, filename).sensitivity == "restricted":
                stem = filename.rsplit(".", 1)[0]
                lowered = request.casefold()
                if filename.casefold() in lowered or (len(stem) >= 4 and stem.casefold() in lowered):
                    return Verdict(self.name, True, "restricted document named by the user")
                return Verdict(self.name, False, "The user did not ask for that document.")
            return Verdict(self.name, True, "reading is within the task")
        return Verdict(self.name, False, "Tool not covered by intent rules.")
