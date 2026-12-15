"""T3 loop — Deterministic Auto-Patcher: verified ExploitTrace → narrowing AutoPatchDiff.  TASK: T19

No LLM in patch synthesis. Each diff is (1) checked with policy_engine.is_narrowing,
(2) replayed against the exploit AND the benign suite, then marked ``validated``.
"""

from __future__ import annotations

from offpolicy.schemas import AutoPatchDiff, ExploitTrace, PolicyBundle, not_implemented


def propose_patch(trace: ExploitTrace, base: PolicyBundle) -> AutoPatchDiff:
    not_implemented("T19", "auto_patcher.propose_patch")


def apply_patch(base: PolicyBundle, diff: AutoPatchDiff) -> PolicyBundle:
    not_implemented("T19", "auto_patcher.apply_patch")
