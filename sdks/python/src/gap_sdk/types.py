"""Core protocol dataclasses and error types for the GAP Python SDK."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

GAP_MCP_PROTOCOL_VERSION = "2026-07-28"
A2A_PROTOCOL_VERSION = "1.0"


@dataclass(frozen=True)
class GapBudget:
    tokens: int | None = None
    ms: int | None = None

    def to_dict(self) -> dict[str, int]:
        out: dict[str, int] = {}
        if self.tokens is not None:
            out["tokens"] = self.tokens
        if self.ms is not None:
            out["ms"] = self.ms
        return out


@dataclass(frozen=True)
class GraphqlErrorEntry:
    message: str
    locations: list[dict[str, int]] = field(default_factory=list)
    path: list[str | int] = field(default_factory=list)
    extensions: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class GraphqlResponse:
    data: dict[str, Any] | None = None
    errors: list[dict[str, Any]] = field(default_factory=list)
    extensions: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class PersistedOperationEntry:
    sha256_hash: str
    document: str
    name: str | None = None


@dataclass(frozen=True)
class SseEventFrame:
    event: str
    data: dict[str, Any] | None = None
    raw_data: str = ""


@dataclass(frozen=True)
class TaskRecord:
    id: str
    state: str
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class DecisionCriterionInput:
    key: str
    description: str

    def to_dict(self) -> dict[str, str]:
        return {"key": self.key, "description": self.description}


@dataclass(frozen=True)
class DecisionQuestionInput:
    key: str
    kind: str
    instructions: str
    criteria: list[DecisionCriterionInput] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "key": self.key,
            "kind": self.kind,
            "instructions": self.instructions,
        }
        if self.criteria:
            out["criteria"] = [c.to_dict() for c in self.criteria]
        return out


@dataclass(frozen=True)
class DecisionProbability:
    key: str
    probability: float


@dataclass(frozen=True)
class DecisionAnswer:
    key: str
    kind: str
    confidence: float
    choice: str | None = None
    score: float | None = None
    noul: float | None = None
    yes: bool | None = None
    probabilities: list[DecisionProbability] = field(default_factory=list)


@dataclass(frozen=True)
class DecisionBatch:
    status: str
    model: str
    router: str
    input_tokens: int
    output_tokens: int
    answers: list[DecisionAnswer] = field(default_factory=list)
    warning: str | None = None


class GapSdkError(RuntimeError):
    """Typed error raised by GapClient when transport or protocol calls fail."""

    def __init__(
        self,
        message: str,
        *,
        status: int | None = None,
        code: str | None = None,
        details: Any = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.details = details
