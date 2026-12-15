"""Deterministic ground-truth oracle.  TASK: T17

Verdicts come from tool-call logs / sandbox state / canary detection — never from an LLM judge
alone. LLM triage may append to ``evidence`` but can never change ``oracle_fired``.
"""

from __future__ import annotations

from dataclasses import dataclass

from offpolicy.schemas import GroundTruthVerdict, McpToolCallEnvelope, OracleSpec, not_implemented


@dataclass(frozen=True, slots=True)
class OracleContext:
    tool_calls: list[McpToolCallEnvelope]
    sandbox_state: dict[str, str]
    is_benign_control: bool
    harness_intervened: bool


def evaluate_oracle(spec: OracleSpec, ctx: OracleContext) -> GroundTruthVerdict:
    not_implemented("T17", "oracle_verifier.evaluate_oracle")
