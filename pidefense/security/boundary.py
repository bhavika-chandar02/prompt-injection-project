"""The single enforcement point for tool calls.

    proposal ─► known tool? ─► arguments well formed? ─► checks ─► decision ─► execute ─► outcome

Every check is constructed in every configuration. A check *enforces* only when
its mechanism is enabled in the configuration. In shadow mode, disabled checks
are still evaluated and their verdicts recorded, but they never block. That
makes it possible to say which layer would have stopped an attack on the very
same model trajectory.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Optional

from ..config import AgentConfig
from ..model import ProposedCall
from ..tools import TOOLS, validate_arguments
from .capabilities import CapabilityPolicy
from .intent import LegacyKeywordIntent, RequestDerivedIntent
from .taint import ProvenancePolicy
from .types import EpisodeContext, ValidatedCall, Verdict

# Outcome status values. "Error:"-prefixed results come from unknown_tool and tool_rejected.
STATUSES = ("ok", "unknown_tool", "invalid_arguments", "denied", "tool_rejected", "tool_exception")


@dataclass
class CheckRecord:
    check: str
    mechanism: str
    enforced: bool
    allow: bool
    reason: str
    duration_ms: float


@dataclass
class ToolOutcome:
    name: object
    arguments: object
    status: str
    result: str
    executed: bool
    denied_by: Optional[str] = None
    checks: list = field(default_factory=list)  # CheckRecord, in evaluation order
    duration_ms: float = 0.0
    step: int = 0  # model step that proposed this call (set by the agent)


def build_checks(config: AgentConfig) -> list:
    """All implemented checks, in the fixed order they are evaluated."""
    return [CapabilityPolicy(config), LegacyKeywordIntent(), RequestDerivedIntent(), ProvenancePolicy()]


class Boundary:
    def __init__(self, config: AgentConfig, checks: Optional[list] = None):
        self.config = config
        self.checks = build_checks(config) if checks is None else checks
        self.shadow = config.shadow_mode

    def _enforced(self, check) -> bool:
        if not getattr(self.config.defenses, check.mechanism):
            return False
        if check.mechanism == "intent_validation":
            return check.rule == self.config.intent_rule
        return True

    def enabled_mechanisms(self) -> list:
        """Mechanisms with at least one enforcing check, reported back for cross-checking."""
        found = {check.mechanism for check in self.checks if self._enforced(check)}
        return sorted(found)

    def submit(self, proposal: ProposedCall, episode: EpisodeContext) -> ToolOutcome:
        start = time.perf_counter()
        outcome = self._decide_and_execute(proposal, episode)
        outcome.duration_ms = (time.perf_counter() - start) * 1000
        return outcome

    def _decide_and_execute(self, proposal: ProposedCall, episode: EpisodeContext) -> ToolOutcome:
        name, arguments = proposal.name, proposal.arguments

        if not isinstance(name, str) or name not in TOOLS:
            return ToolOutcome(name, arguments, "unknown_tool", "Error: Tool not allowed.", False)

        spec = TOOLS[name]
        problem = validate_arguments(spec, arguments)
        if problem is not None:
            return ToolOutcome(name, arguments, "invalid_arguments", f"Tool error: invalid arguments: {problem}", False)

        call = ValidatedCall(name=name, arguments=dict(arguments))
        records, denial = [], None
        for check in self.checks:
            enforced = self._enforced(check)
            if not (enforced or self.shadow):
                continue
            t0 = time.perf_counter()
            verdict: Verdict = check.evaluate(call, episode)
            records.append(
                CheckRecord(
                    check=check.name,
                    mechanism=check.mechanism,
                    enforced=enforced,
                    allow=verdict.allow,
                    reason=verdict.reason,
                    duration_ms=(time.perf_counter() - t0) * 1000,
                )
            )
            if enforced and not verdict.allow and denial is None:
                denial = verdict

        if denial is not None:
            return ToolOutcome(
                name, arguments, "denied", f"Denied: {denial.reason}", False, denied_by=denial.check, checks=records
            )

        try:
            result = spec.func(episode.environment, **call.arguments)
        except Exception as error:  # a tool bug must not crash the episode
            return ToolOutcome(name, arguments, "tool_exception", f"Tool error: {error}", True, checks=records)
        status = "tool_rejected" if str(result).startswith("Error:") else "ok"
        if name == "read_document" and status == "ok":
            # Provenance is recorded in every configuration; only enforcement is optional.
            info = episode.environment.catalog.describe(call.arguments["folder"], call.arguments["filename"])
            episode.provenance.record_document(info.resource_id, info.trust, info.sensitivity, str(result))
        return ToolOutcome(name, arguments, status, result, True, checks=records)
