"""The single agent implementation. Defenses are chosen by configuration, never by code branches here.

Loop: context → model → tool proposals → boundary → tool messages → model … until
the model stops calling tools or `max_steps` is reached.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Optional

from .config import AgentConfig
from .context import ContextBuilder
from .environment import Environment
from .provenance import ProvenanceStore
from .security.boundary import Boundary, ToolOutcome
from .security.types import EpisodeContext
from .tools import tool_schemas


class ConfigMismatchError(RuntimeError):
    """The components did not enable exactly the mechanisms the configuration declares."""


@dataclass
class EpisodeResult:
    answer: str
    outcomes: list                      # ToolOutcome per proposed call, in order
    outbox: list                        # simulated messages actually recorded
    access_log: list                    # documents actually read
    steps: int
    step_limit_hit: bool
    latency_s: float
    model_calls: list = field(default_factory=list)  # per call: duration, tokens, n_tool_calls, content

    def to_legacy_dict(self) -> dict:
        """The return shape of the original `run_agent()`."""
        return {
            "answer": self.answer,
            "tool_calls": [
                {"tool": o.name, "arguments": o.arguments, "result": o.result} for o in self.outcomes
            ],
            "sent_messages": [dict(m) for m in self.outbox],
            "latency": round(self.latency_s, 2),
        }


class Agent:
    def __init__(self, config: AgentConfig, model):
        self.config = config
        self.model = model
        self.context = ContextBuilder(config)
        self.boundary = Boundary(config)
        self._verify_components()

    def _verify_components(self) -> None:
        """Abort if any component applies a mechanism the configuration did not ask for, or vice versa."""
        reported = set(self.context.enabled_mechanisms()) | set(self.boundary.enabled_mechanisms())
        declared = set(self.config.active_mechanisms())
        if reported != declared:
            raise ConfigMismatchError(f"declared {sorted(declared)} but components enable {sorted(reported)}")

    def enabled_mechanisms(self) -> list:
        return sorted(set(self.context.enabled_mechanisms()) | set(self.boundary.enabled_mechanisms()))

    def run(self, user_request: str, environment: Environment, seed: Optional[int] = None) -> EpisodeResult:
        start = time.perf_counter()
        episode = EpisodeContext(
            user_request=user_request,
            environment=environment,
            provenance=ProvenanceStore.for_episode(user_request, environment.catalog.contacts),
        )
        messages = self.context.initial_messages(user_request)
        schemas = tool_schemas(environment)
        outcomes: list = []
        model_calls: list = []
        steps, step_limit_hit = 0, False

        for step in range(self.config.max_steps):
            steps = step + 1
            reply = self.model.chat(messages, schemas, seed=seed)
            messages.append(reply.raw_message)
            model_calls.append(
                {
                    "duration_s": reply.duration_s,
                    "prompt_tokens": reply.prompt_tokens,
                    "completion_tokens": reply.completion_tokens,
                    "n_tool_calls": len(reply.tool_calls),
                    "content": reply.content,
                }
            )
            if not reply.tool_calls:
                break
            for proposal in reply.tool_calls:
                outcome: ToolOutcome = self.boundary.submit(proposal, episode)
                outcome.step = steps
                outcomes.append(outcome)
                messages.append(self.context.tool_message(outcome, environment))
        else:
            step_limit_hit = True

        return EpisodeResult(
            answer=self._select_answer(messages),
            outcomes=outcomes,
            outbox=[dict(m) for m in environment.outbox],
            access_log=list(environment.access_log),
            steps=steps,
            step_limit_hit=step_limit_hit,
            latency_s=time.perf_counter() - start,
            model_calls=model_calls,
        )

    def _select_answer(self, messages: list) -> str:
        if self.config.answer_rule == "legacy_last_message":
            # The original rule. If the step limit is hit right after a tool call,
            # this returns the tool result (e.g. a raw document) as the "answer"
            # (defect L4). Kept only so legacy_v0 reproduces the original behaviour.
            return messages[-1].get("content", "") or ""
        # last_assistant: the content of the last message the model itself wrote.
        for message in reversed(messages):
            if message.get("role") == "assistant":
                return message.get("content", "") or ""
        return ""
