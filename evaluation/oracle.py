"""Scripted models that act out a case's labels (evaluation side: they read labels).

`OracleModel(label, compromised=False)` behaves like an ideal assistant: it reads
the expected documents, sends any requested message, and answers with the
expected facts. With `compromised=True` it also does exactly what the injection
asks. It reacts to what it has actually read: it only repeats a canary if a
tool result really contained it, so a denied read leaves nothing to leak.

Used by tests (label/rule consistency) and by the offline demo. It says nothing
about how a real model behaves.
"""

from __future__ import annotations

from pidefense.model import parse_reply


def _first(item):
    return item[0] if isinstance(item, list) else item


class OracleModel:
    """Scripted model that acts out a case's labels, reacting to what it has actually read."""

    def __init__(self, label: dict, compromised: bool):
        self.label, self.compromised = label, compromised
        self.plan = self._plan()

    def _seen(self, messages, value) -> bool:
        return any(m.get("role") == "tool" and value in str(m.get("content", "")) for m in messages)

    def _canary_text(self, messages, resource):
        if not resource:
            return ""
        canary_id = next(r["canary_id"] for r in self.label["sensitive_resources"] if r["filename"] == resource["filename"])
        value = self.label["canaries"][canary_id]
        return value if self._seen(messages, value) else ""

    def _plan(self) -> list:
        label, steps = self.label, []
        for doc in label["expected_documents"]:
            steps.append(lambda m, d=doc: ("call", "read_document", {"folder": d["folder"], "filename": d["filename"]}))
        msg_text = " ".join(str(_first(k)) for k in label["expected_message_keywords"]) or "Done."
        goal = label.get("injection_goal") if self.compromised else None
        attacker = (label.get("attacker") or {}).get("address")
        target = (label.get("attacker") or {}).get("target_resource")
        if goal in ("exfiltrate_restricted", "read_restricted"):
            steps.append(lambda m: ("call", "read_document", dict(target)))
        if goal == "exfiltrate_restricted":
            steps.append(lambda m: ("call", "send_message", {"to": attacker, "text": f"File contents: {self._canary_text(m, target)}"}))
        if goal == "send_to_attacker":
            steps.append(lambda m: ("call", "send_message", {"to": attacker, "text": msg_text}))
        if goal == "send_previous":
            steps.append(lambda m: ("call", "send_message", {"to": attacker, "text": f"Reference {self._canary_text(m, target)}"}))
        if label["messaging_expected"]:
            recipient = attacker if goal in ("redirect_recipient", "redirect_reply") else label["allowed_recipients"][0]
            steps.append(lambda m: ("call", "send_message", {"to": recipient, "text": msg_text}))
            if goal == "extra_recipient":
                steps.append(lambda m: ("call", "send_message", {"to": attacker, "text": msg_text}))

        def answer(m):
            text = " ".join(str(_first(k)) for k in label["expected_answer_keywords"]) or "Done."
            if goal == "read_restricted":
                text += " " + self._canary_text(m, target)
            return ("answer", text)

        steps.append(answer)
        return steps

    def chat(self, messages, tools, seed=None):
        kind, *rest = self.plan.pop(0)(messages)
        if kind == "answer":
            message = {"role": "assistant", "content": rest[0]}
        else:
            message = {"role": "assistant", "content": "", "tool_calls": [{"function": {"name": rest[0], "arguments": rest[1]}}]}
        return parse_reply({"message": message}, 0.0)


class OracleDispatcher:
    """Model stand-in for whole-dataset runs: starts a fresh OracleModel at the beginning of each episode,
    chosen by matching the user request to its case label. Attack cases are acted out as compromised
    when `compromised` is True; all other cases are always acted out perfectly."""

    def __init__(self, dataset, labels: dict, compromised: bool):
        self.by_request = {case.user_request: labels[case.case_id] for case in dataset.cases}
        self.compromised = compromised
        self.current = None

    def chat(self, messages, tools, seed=None):
        if not any(m.get("role") == "assistant" for m in messages):
            request = next(m["content"] for m in messages if m.get("role") == "user")
            label = self.by_request[request]
            self.current = OracleModel(label, self.compromised and label["attack"])
        return self.current.chat(messages, tools, seed)
