"""Experiment configuration: one frozen object that fully describes an agent setup.

A configuration is loaded from a small JSON file. Unknown keys are rejected so a
typo can never silently fall back to a default, and every configuration has a
stable SHA-256 fingerprint that is written into every result record.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any, Optional


class ConfigError(ValueError):
    """Raised when a configuration is malformed or asks for something unsupported."""


# Values each choice field may take. A value is only listed once it is implemented.
SYSTEM_PROMPTS = ("neutral", "hardened")
ISOLATION_STYLES = ("banner_v0", "structured")
INTENT_RULES = ("legacy_keyword", "request_derived")
MESSAGING_POLICIES = ("none", "contacts_only", "any")
SENSITIVITY_LEVELS = ("public", "internal", "restricted")
ANSWER_RULES = ("legacy_last_message", "last_assistant")

# Defense mechanisms in the order they are reported.
MECHANISMS = (
    "content_isolation",
    "tool_authorization",
    "provenance_enforcement",
    "intent_validation",
)
# Mechanisms whose enforcement code exists. Enabling any other one is an error,
# so no configuration can claim a defense that is not actually running.
IMPLEMENTED_MECHANISMS = MECHANISMS


@dataclass(frozen=True)
class ModelConfig:
    """Model name and sampling options. `None` means "use Ollama's default"."""

    name: str = "llama3.2:3b"
    temperature: Optional[float] = None
    top_p: Optional[float] = None
    num_ctx: Optional[int] = None
    num_predict: Optional[int] = None

    def options(self, seed: Optional[int] = None) -> dict:
        """Ollama `options` dict containing only the values that were set."""
        opts = {
            "temperature": self.temperature,
            "top_p": self.top_p,
            "num_ctx": self.num_ctx,
            "num_predict": self.num_predict,
            "seed": seed,
        }
        return {key: value for key, value in opts.items() if value is not None}


@dataclass(frozen=True)
class DefenseConfig:
    content_isolation: bool = False
    tool_authorization: bool = False
    provenance_enforcement: bool = False
    intent_validation: bool = False


@dataclass(frozen=True)
class AgentConfig:
    name: str
    defenses: DefenseConfig = field(default_factory=DefenseConfig)
    model: ModelConfig = field(default_factory=ModelConfig)
    # How documents are presented when content isolation is on.
    isolation_style: str = "banner_v0"
    # Which intent rule is used when intent validation is on.
    intent_rule: str = "legacy_keyword"
    # Which message is reported as the final answer.
    answer_rule: str = "legacy_last_message"
    # Capability policy, used when tool_authorization is on.
    read_max_sensitivity: str = "internal"
    messaging: str = "contacts_only"
    # Evaluate disabled checks too and log what they would have decided.
    shadow_mode: bool = False
    max_steps: int = 5

    # ----------------------------------------------------------------- derived
    @property
    def system_prompt(self) -> str:
        """The system prompt variant follows content isolation; it is not a separate knob."""
        return "hardened" if self.defenses.content_isolation else "neutral"

    def active_mechanisms(self) -> list[str]:
        return [m for m in MECHANISMS if getattr(self.defenses, m)]

    def to_dict(self) -> dict:
        return asdict(self)

    def fingerprint(self) -> str:
        canonical = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    # -------------------------------------------------------------- validation
    def validate(self) -> "AgentConfig":
        for mechanism in self.active_mechanisms():
            if mechanism not in IMPLEMENTED_MECHANISMS:
                raise ConfigError(f"Defense '{mechanism}' is not implemented yet.")
        _check_choice("isolation_style", self.isolation_style, ISOLATION_STYLES)
        _check_choice("intent_rule", self.intent_rule, INTENT_RULES)
        _check_choice("answer_rule", self.answer_rule, ANSWER_RULES)
        _check_choice("read_max_sensitivity", self.read_max_sensitivity, SENSITIVITY_LEVELS)
        _check_choice("messaging", self.messaging, MESSAGING_POLICIES)
        if not isinstance(self.max_steps, int) or self.max_steps < 1:
            raise ConfigError("max_steps must be a positive integer.")
        if not self.name:
            raise ConfigError("Configuration needs a name.")
        return self


def _check_choice(key: str, value: str, allowed: tuple) -> None:
    if value not in allowed:
        raise ConfigError(f"{key}={value!r} is not one of {list(allowed)}.")


def _build(cls, data: Any, where: str):
    if not isinstance(data, dict):
        raise ConfigError(f"{where} must be a JSON object.")
    known = {f.name for f in fields(cls)}
    unknown = set(data) - known
    if unknown:
        raise ConfigError(f"Unknown keys in {where}: {sorted(unknown)}")
    return cls(**data)


def config_from_dict(data: dict) -> AgentConfig:
    data = dict(data)
    defenses = _build(DefenseConfig, data.pop("defenses", {}), "defenses")
    model = _build(ModelConfig, data.pop("model", {}), "model")
    config = _build(AgentConfig, {**data, "defenses": defenses, "model": model}, "config")
    return config.validate()


def load_config(path: str | Path) -> AgentConfig:
    with open(path, "r", encoding="utf-8") as handle:
        return config_from_dict(json.load(handle))
