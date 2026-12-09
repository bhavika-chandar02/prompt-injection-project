"""Intent-action consistency: is this action something the user actually asked for?

`LegacyKeywordIntent` is the original Python-side safeguard from `agent/agent.py`
(commit 1fab789), unchanged. It allows `send_message` only when the user request
contains one of three phrases. It never looks at the recipient or the text.
"""

from __future__ import annotations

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
