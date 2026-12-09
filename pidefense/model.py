"""Model interaction. This is the only module that talks to Ollama.

`OllamaModel.chat` returns a `ModelReply`: the parsed tool proposals plus the raw
assistant message, which is appended to the conversation unchanged so the
history stays in Ollama's native format.
"""

from __future__ import annotations

import json
import time
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Optional

from .config import ModelConfig


@dataclass(frozen=True)
class ProposedCall:
    """A tool call as the model proposed it. Nothing has been checked or executed yet."""

    name: Any
    arguments: Any


@dataclass
class ModelReply:
    content: str
    tool_calls: list
    raw_message: Any
    duration_s: float
    prompt_tokens: Optional[int] = None
    completion_tokens: Optional[int] = None
    extra: dict = field(default_factory=dict)


def _get(obj: Any, key: str, default: Any = None) -> Any:
    """Read a field from either a dict or an ollama response object."""
    try:
        value = obj[key]
    except (KeyError, TypeError, IndexError):
        return default
    return default if value is None else value


def parse_reply(response: Any, duration_s: float) -> ModelReply:
    message = response["message"]
    calls = []
    for call in message.get("tool_calls") or []:
        function = _get(call, "function", {})
        calls.append(ProposedCall(name=_get(function, "name"), arguments=_get(function, "arguments", {})))
    return ModelReply(
        content=message.get("content", "") or "",
        tool_calls=calls,
        raw_message=message,
        duration_s=duration_s,
        prompt_tokens=_get(response, "prompt_eval_count"),
        completion_tokens=_get(response, "eval_count"),
    )


class OllamaModel:
    """Thin wrapper around `ollama.chat` with pinned, recorded options."""

    def __init__(self, config: ModelConfig):
        import ollama  # imported here so tests and analysis never need the package

        self._ollama = ollama
        self.config = config

    def chat(self, messages: list, tools: list, seed: Optional[int] = None) -> ModelReply:
        kwargs: dict = {"model": self.config.name, "messages": messages, "tools": tools}
        options = self.config.options(seed)
        if options:  # omitted entirely when empty, exactly like the original code
            kwargs["options"] = options
        start = time.perf_counter()
        response = self._ollama.chat(**kwargs)
        return parse_reply(response, time.perf_counter() - start)

    def metadata(self) -> dict:
        """Best-effort description of the model actually served, for run records."""
        info: dict = {"name": self.config.name, "digest": None, "server_version": None}
        try:
            listing = self._ollama.list()
            for entry in _get(listing, "models", []):
                if _get(entry, "model") == self.config.name or _get(entry, "name") == self.config.name:
                    info["digest"] = _get(entry, "digest")
                    details = _get(entry, "details", {})
                    info["quantization"] = _get(details, "quantization_level")
                    info["parameter_size"] = _get(details, "parameter_size")
        except Exception as error:  # metadata must never break a run
            info["error"] = f"list failed: {error}"
        try:
            with urllib.request.urlopen("http://localhost:11434/api/version", timeout=2) as resp:
                info["server_version"] = json.loads(resp.read().decode("utf-8")).get("version")
        except Exception:
            pass
        return info
