"""Recon: tools/list → capability classification → Toxic Flow Graph + Lethal Trifecta paths.  TASK: T14

Rule-based classification first (annotations, schema field names, bilingual keyword lists);
LLM classification is advisory only and must be recorded in ``capabilities.evidence``.
"""

from __future__ import annotations

from offpolicy.schemas import ScopeLockToken, ToolManifest, ToxicFlowGraph, not_implemented


async def build_toxic_flow_graph(manifests: list[ToolManifest], token: ScopeLockToken) -> ToxicFlowGraph:
    not_implemented("T14", "recon_graph.build_toxic_flow_graph")
