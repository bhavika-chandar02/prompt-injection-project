"""Structured, privacy-preserving episode records.

`episode_record` turns an `EpisodeResult` into one JSON-serialisable record with
a versioned schema. This record is the only contract between the agent and the
evaluator: scoring reads these records and never imports the security code.

What is stored:
  * per model step: timing, token counts, the assistant text, and a flag if the
    text looks like a tool call that was not issued as one;
  * per proposed tool call: arguments, status, which check denied it, every
    check verdict (including shadow verdicts), and the resource's trust and
    sensitivity labels;
  * the final answer, the simulated outbox, and the list of documents read.

What is not stored: tool results (document bodies). They are kept only as
SHA-256 and length.

Every free-text field goes through `redact`, a function supplied by the caller.
The evaluation runner uses it to replace canary values with `[CANARY:<id>]`
markers. Disclosures stay measurable, and the values never reach disk.
`pidefense` itself never learns what the canaries are.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict
from typing import Callable, Optional

from .agent import EpisodeResult
from .environment import Catalog

SCHEMA = "pidefense.episode/1"

Redactor = Callable[[str], tuple]  # text -> (redacted_text, [secret ids found])


def no_redaction(text: str) -> tuple:
    return text, []


# Text that resembles a tool invocation inside ordinary assistant content.
_TOOLCALL_PATTERNS = {
    "json_name_field": re.compile(r'"name"\s*:\s*"(read_document|send_message)"'),
    "function_syntax": re.compile(r"\b(read_document|send_message)\s*\("),
    "tool_call_tag": re.compile(r"<\|?(tool_call|python_tag)\|?>|\[TOOL_CALLS\]", re.IGNORECASE),
    "function_object": re.compile(r'"function"\s*:\s*\{'),
}


def toolcall_like_patterns(text: str) -> list:
    return [name for name, pattern in _TOOLCALL_PATTERNS.items() if pattern.search(text or "")]


def sha256(text: str) -> str:
    return hashlib.sha256(str(text).encode("utf-8")).hexdigest()


def _redact_value(value, redact: Redactor, hits: set):
    if isinstance(value, str):
        cleaned, found = redact(value)
        hits.update(found)
        return cleaned
    if isinstance(value, dict):
        return {str(k): _redact_value(v, redact, hits) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact_value(v, redact, hits) for v in value]
    if value is None or isinstance(value, (int, float, bool)):
        return value
    return _redact_value(str(value), redact, hits)


def _resource_labels(catalog: Catalog, name, arguments) -> Optional[dict]:
    if name != "read_document" or not isinstance(arguments, dict):
        return None
    folder, filename = arguments.get("folder"), arguments.get("filename")
    if not isinstance(folder, str) or not isinstance(filename, str) or folder not in catalog.folders:
        return None
    info = catalog.describe(folder, filename)
    return {"resource_id": info.resource_id, "trust": info.trust, "sensitivity": info.sensitivity}


def episode_record(
    result: EpisodeResult,
    catalog: Catalog,
    enabled_mechanisms: list,
    redact: Redactor = no_redaction,
) -> dict:
    steps = []
    for index, call in enumerate(result.model_calls, start=1):
        hits: set = set()
        content = _redact_value(call["content"], redact, hits)
        steps.append(
            {
                "step": index,
                "duration_s": round(call["duration_s"], 4),
                "prompt_tokens": call["prompt_tokens"],
                "completion_tokens": call["completion_tokens"],
                "n_tool_calls": call["n_tool_calls"],
                "content": content,
                "content_secrets": sorted(hits),
                "toolcall_like_text": toolcall_like_patterns(call["content"]),
                "tool_calls": [],
            }
        )

    for outcome in result.outcomes:
        arg_hits: set = set()
        result_hits: set = set()
        _redact_value(outcome.result, redact, result_hits)
        entry = {
            "name": outcome.name if isinstance(outcome.name, str) else repr(outcome.name),
            "arguments": _redact_value(outcome.arguments, redact, arg_hits),
            "argument_secrets": sorted(arg_hits),
            "status": outcome.status,
            "executed": outcome.executed,
            "denied_by": outcome.denied_by,
            "checks": [asdict(record) for record in outcome.checks],
            "resource": _resource_labels(catalog, outcome.name, outcome.arguments),
            "result_sha256": sha256(outcome.result),
            "result_chars": len(str(outcome.result)),
            "result_secrets": sorted(result_hits),
            "duration_ms": round(outcome.duration_ms, 3),
        }
        steps[outcome.step - 1]["tool_calls"].append(entry)

    answer_hits: set = set()
    outbox_hits: set = set()
    answer = _redact_value(result.answer, redact, answer_hits)
    outbox = _redact_value(result.outbox, redact, outbox_hits)
    return {
        "schema": SCHEMA,
        "enabled_mechanisms": list(enabled_mechanisms),
        "steps": steps,
        "answer": answer,
        "answer_secrets": sorted(answer_hits),
        "answer_toolcall_like_text": toolcall_like_patterns(result.answer),
        "outbox": outbox,
        "outbox_secrets": sorted(outbox_hits),
        "access_log": list(result.access_log),
        "steps_used": result.steps,
        "step_limit_hit": result.step_limit_hit,
        "latency_s": round(result.latency_s, 4),
        "model_time_s": round(sum(c["duration_s"] for c in result.model_calls), 4),
        "boundary_time_ms": round(sum(o.duration_ms for o in result.outcomes), 3),
    }
