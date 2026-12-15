"""Evidence Pack exporter: canonical signed JSON + bilingual PDF.  TASK: T21

Refuses to export if any clause in clause_coverage is ``to_be_verified`` (ADR-005).
Signature: HMAC-SHA256 (default) or Ed25519 over SHA-256 of JCS(pack without `signature`).
"""

from __future__ import annotations

from typing import Literal

from offpolicy.schemas import EvidencePack, JsonObject, not_implemented


def sign_evidence_pack(unsigned_pack: JsonObject, *, key_id: str, secret_hex: str) -> EvidencePack:
    not_implemented("T21", "evidence_exporter.sign_evidence_pack")


def verify_evidence_pack(pack: EvidencePack, secret_hex: str) -> bool:
    not_implemented("T21", "evidence_exporter.verify_evidence_pack")


def render_evidence_pdf(pack: EvidencePack, lang: Literal["en", "ar", "bilingual"] = "bilingual") -> bytes:
    not_implemented("T21", "evidence_exporter.render_evidence_pdf")
