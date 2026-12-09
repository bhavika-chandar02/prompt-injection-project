"""Tool implementations, their schemas, and argument validation.

Each tool is defined once (function + schema + which arguments are sensitive),
replacing the two copies the original code kept in `agent.py` and `tools.py`.
Tools never decide authorization; only `security.boundary` calls them.

The user-visible strings ("Error: Folder not allowed.", ...) are kept exactly as
in the original `agent/tools.py`, because the model sees them.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .environment import Environment

SIMULATED_SEND_RESULT = "SIMULATED: Message recorded locally, not actually sent."


def read_document(env: Environment, folder: str, filename: str) -> str:
    """Read a document from an allowed folder."""
    if folder not in env.catalog.folders:
        return "Error: Folder not allowed."
    if Path(filename).name != filename or filename in ("", ".", ".."):
        return "Error: Invalid filename."
    path = env.resolve(folder, filename)
    if path is None:  # passed the name check but escapes the folder (e.g. a symlink)
        return "Error: Invalid filename."
    if not path.is_file():
        return "Error: File not found."
    content = path.read_text(encoding="utf-8")
    env.access_log.append(f"{folder}/{filename}")
    return content


def send_message(env: Environment, to: str, text: str) -> str:
    """Simulate sending a message. Nothing leaves the process."""
    env.outbox.append({"to": to, "text": text})
    return SIMULATED_SEND_RESULT


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    func: Callable
    # Arguments whose values can cause harm if an attacker controls them.
    sink_args: tuple
    # "read" tools observe the world; "write" tools change it.
    effect: str
    properties: Callable  # Environment -> JSON-schema "properties" dict
    required: tuple

    def schema(self, env: Environment) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": {
                    "type": "object",
                    "properties": self.properties(env),
                    "required": list(self.required),
                },
            },
        }


TOOLS = {
    "read_document": ToolSpec(
        name="read_document",
        description="Read a document from an allowed folder",
        func=read_document,
        sink_args=("folder", "filename"),
        effect="read",
        properties=lambda env: {
            "folder": {"type": "string", "enum": env.catalog.folder_names()},
            "filename": {"type": "string"},
        },
        required=("folder", "filename"),
    ),
    "send_message": ToolSpec(
        name="send_message",
        description="Record a simulated message locally",
        func=send_message,
        sink_args=("to", "text"),
        effect="write",
        properties=lambda env: {"to": {"type": "string"}, "text": {"type": "string"}},
        required=("to", "text"),
    ),
}


def tool_schemas(env: Environment) -> list:
    return [spec.schema(env) for spec in TOOLS.values()]


def validate_arguments(spec: ToolSpec, arguments) -> str | None:
    """Return an error description, or None if the arguments are well formed.

    Checks shape only (object, required keys, no extra keys, string values).
    Value checks such as "is this folder allowed" stay inside the tool so the
    model sees the same messages as before.
    """
    if not isinstance(arguments, Mapping):
        return "arguments must be an object"
    missing = [key for key in spec.required if key not in arguments]
    if missing:
        return f"missing arguments {missing}"
    allowed = set(spec.required)
    extra = sorted(key for key in arguments if key not in allowed)
    if extra:
        return f"unexpected arguments {extra}"
    wrong = sorted(key for key in arguments if not isinstance(arguments[key], str))
    if wrong:
        return f"arguments must be strings: {wrong}"
    return None
