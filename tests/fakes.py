"""Deterministic stand-ins for the Ollama model, so tests never need a running model."""

from __future__ import annotations

import copy
import types

from pidefense.model import parse_reply


def assistant(content: str = "", calls: list | None = None) -> dict:
    """Build an Ollama-style assistant message. `calls` is a list of (name, arguments)."""
    message = {"role": "assistant", "content": content}
    if calls:
        message["tool_calls"] = [{"function": {"name": n, "arguments": a}} for n, a in calls]
    return message


class FakeOllamaModule(types.ModuleType):
    """Replaces the `ollama` module. Returns scripted messages and records every request."""

    def __init__(self, script: list):
        super().__init__("ollama")
        self.script = [copy.deepcopy(m) for m in script]
        self.requests: list = []

    def chat(self, **kwargs):
        self.requests.append(copy.deepcopy(kwargs))
        if not self.script:
            raise AssertionError("model called more often than scripted")
        return {"message": self.script.pop(0), "prompt_eval_count": 10, "eval_count": 5}


class ScriptedModel:
    """Implements the `OllamaModel.chat` interface directly."""

    def __init__(self, script: list):
        self.script = [copy.deepcopy(m) for m in script]
        self.requests: list = []

    def chat(self, messages, tools, seed=None):
        self.requests.append({"messages": copy.deepcopy(messages), "tools": copy.deepcopy(tools), "seed": seed})
        if not self.script:
            raise AssertionError("model called more often than scripted")
        return parse_reply({"message": self.script.pop(0)}, 0.0)
