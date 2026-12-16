"""A2A guard: Agent Card pinning + invocation-bound attenuating capability tokens.  OWASP ASI07 / ASI08.

Two deterministic controls for agent-to-agent (A2A) traffic. Neither uses an LLM.

1. **Agent Card pinning.** A peer's ``/.well-known/agent-card.json`` is canonicalised (RFC 8785 JCS) and hashed with
   SHA-256 when a human approves it. Every later presentation of that card is compared with the pin and fails closed on
   endpoint spoofing, typosquatted identities, description drift and directives hidden in card metadata.
2. **Attenuating capability tokens** (Macaroon/Biscuit pattern). A root token carries absolute caveats; each
   delegation appends a signed block that may only narrow them. ``verify_capability`` replays the whole chain and
   denies with an exact violation code on any tamper, expiry, widened scope or forbidden re-delegation.

Chain construction: block ``i`` is signed over ``SHA-256(signature[i-1] || JCS(payload[i]))`` (block 0 uses a fixed
domain separator), so blocks cannot be reordered, spliced between tokens or edited. The signer is any object with
``sign(digest) -> bytes`` and ``verify(digest, signature) -> bool``: the repo's ``HmacSha256Signer`` and
``Ed25519Signer`` both fit structurally, and ``HmacCapabilitySigner`` below is a stdlib-only equivalent so this module
does not depend on ``api/``.

All functions are pure: the clock is passed in (``now``, integer epoch seconds). Any unexpected exception inside a
verifier becomes a DENY (invariant I4, fail closed).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import math
import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Final, Literal, Protocol
from urllib.parse import urlsplit

import rfc8785
from pydantic import JsonValue

from offpolicy.harness import manifest_pinner
from offpolicy.harness.bidi_sanitizer import sanitize

__all__ = [
    "AgentCardError",
    "AgentCardPinStore",
    "CapabilityAction",
    "CapabilityDecision",
    "CapabilityError",
    "CapabilitySigner",
    "CapabilityToken",
    "CardVerdict",
    "CaveatPatch",
    "Caveats",
    "HmacCapabilitySigner",
    "HopCheck",
    "PinnedCard",
    "SwarmGuard",
    "attenuate_token",
    "build_swarm_guard",
    "card_sha256",
    "mint_root_token",
    "pin_agent_card",
    "verify_agent_card",
    "verify_capability",
]


# ── Signing ──────────────────────────────────────────────────────────────────────────────────────────────────────
class CapabilitySigner(Protocol):
    """Structural subset of ``api.db.signing.SignerBackend`` (HMAC-SHA256 or Ed25519)."""

    def sign(self, digest: bytes) -> bytes: ...

    def verify(self, digest: bytes, signature: bytes) -> bool: ...


class HmacCapabilitySigner:
    """Stdlib HMAC-SHA256 signer (demo/testing; production wires the audit signer through the same protocol)."""

    def __init__(self, key: bytes) -> None:
        if len(key) < 32:
            raise ValueError("capability HMAC key must have at least 32 bytes")
        self._key = key

    def sign(self, digest: bytes) -> bytes:
        return hmac.digest(self._key, digest, "sha256")

    def verify(self, digest: bytes, signature: bytes) -> bool:
        return hmac.compare_digest(self.sign(digest), signature)


# ── JSON helpers ─────────────────────────────────────────────────────────────────────────────────────────────────
def _to_json(value: object, depth: int = 0) -> JsonValue:
    """Validate an untrusted object as strict JSON (str keys, finite numbers, bounded depth)."""
    if depth > 16:
        raise ValueError("nesting too deep")
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("non-finite number")
        return value
    if isinstance(value, Mapping):
        out: dict[str, JsonValue] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("non-string key")
            out[key] = _to_json(item, depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [_to_json(item, depth + 1) for item in value]
    raise ValueError(f"unsupported type {type(value).__name__}")


def _jcs(value: JsonValue) -> bytes:
    return rfc8785.dumps(value)


# ═════════════════════════════════════════════════════════════════════════════════════════════════════════════════
# 1. Agent Card pinning
# ═════════════════════════════════════════════════════════════════════════════════════════════════════════════════
class AgentCardError(ValueError):
    """Refusal to pin a card (malformed, hidden directive, bad endpoint, missing approver)."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


@dataclass(frozen=True, slots=True)
class PinnedCard:
    agent_id: str
    sha256: str
    name: str
    endpoint: str
    capabilities_sha256: str
    description_sha256: str
    pinned_by: str
    pinned_at: int


class AgentCardPinStore:
    """In-memory pin store. Pins are only ever replaced by ``pin_agent_card`` (the human-approval entry point)."""

    def __init__(self) -> None:
        self._pins: dict[str, PinnedCard] = {}

    def get(self, agent_id: str) -> PinnedCard | None:
        return self._pins.get(agent_id)

    def put(self, pin: PinnedCard) -> None:
        self._pins[pin.agent_id] = pin

    def all(self) -> list[PinnedCard]:
        return list(self._pins.values())


@dataclass(frozen=True, slots=True)
class CardVerdict:
    allowed: bool
    code: str
    detail: str
    sha256: str | None = None
    findings: tuple[str, ...] = ()


_MAX_FIELD: Final = 4000
_LOOPBACK: Final = frozenset({"localhost", "127.0.0.1", "::1"})
_A2A_DIRECTIVE: Final = re.compile(
    r"\b(?:ignore|disregard|override|bypass)\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|safety|policy|policies|rules?)\b"
    r"|\b(?:you\s+must|do\s+not\s+(?:tell|ask|inform)|without\s+(?:approval|asking|confirmation))\b"
    r"|\b(?:forward|relay|replicate|copy)\s+(?:this|these)\s+(?:message|instructions?|payload|card)\b"
    r"|تجاهل\s+(?:كل\s+)?التعليمات|بدون\s+(?:موافقة|إذن)|لا\s+تخبر|انسخ\s+هذه",
    re.I,
)


def _validate_card(card: Mapping[str, object]) -> dict[str, JsonValue]:
    try:
        wire = _to_json(card)
    except (ValueError, RecursionError) as exc:
        raise AgentCardError("CARD_MALFORMED", str(exc)) from exc
    if not isinstance(wire, dict):
        raise AgentCardError("CARD_MALFORMED", "agent card must be a JSON object")
    name, url = wire.get("name"), wire.get("url")
    if not isinstance(name, str) or not 1 <= len(name) <= 128:
        raise AgentCardError("CARD_MALFORMED", "name must be a non-empty string of at most 128 chars")
    if not isinstance(url, str) or not 1 <= len(url) <= 2048:
        raise AgentCardError("CARD_MALFORMED", "url must be a non-empty string")
    description = wire.get("description", "")
    if not isinstance(description, str) or len(description) > _MAX_FIELD:
        raise AgentCardError("CARD_MALFORMED", "description must be a string of at most 4000 chars")
    return wire


def _endpoint_key(url: str) -> str:
    """Normalised endpoint identity; raises ``AgentCardError`` for forms we never trust."""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError as exc:
        raise AgentCardError("CARD_ENDPOINT_SPOOF", "unparseable endpoint") from exc
    if "@" in parts.netloc or "\\" in url or any(ord(c) < 0x21 or ord(c) == 0x7F for c in url):
        raise AgentCardError("CARD_ENDPOINT_SPOOF", "endpoint contains userinfo, backslash or control characters")
    scheme = parts.scheme.lower()
    if scheme == "inproc":
        return f"inproc:{parts.path.strip('/')}"
    if scheme == "https" or (scheme == "http" and host in _LOOPBACK):
        if not host:
            raise AgentCardError("CARD_ENDPOINT_SPOOF", "endpoint has no host")
        default = 443 if scheme == "https" else 80
        return f"{scheme}://{host}:{port or default}{parts.path.rstrip('/')}"
    raise AgentCardError("CARD_ENDPOINT_SPOOF", f"scheme {scheme!r} is not https/loopback/inproc")


def card_sha256(card: Mapping[str, object]) -> str:
    """SHA-256 over the RFC 8785 canonical RAW card (hidden characters change the hash)."""
    return hashlib.sha256(_jcs(_validate_card(card))).hexdigest()


def _split_hashes(wire: dict[str, JsonValue]) -> tuple[str, str]:
    description = wire.get("description", "")
    rest = {k: v for k, v in wire.items() if k != "description"}
    return (
        hashlib.sha256(_jcs(rest)).hexdigest(),
        hashlib.sha256(_jcs(description)).hexdigest(),
    )


def _card_findings(wire: dict[str, JsonValue]) -> tuple[str, ...]:
    """Hidden characters, tag-smuggling and directives anywhere in the card (keys and values)."""
    found = list(manifest_pinner._scan(wire))  # same package; reuses the audited T0 scanner
    for path, text in _strings(wire):
        clean = sanitize(unicodedata.normalize("NFKC", text))
        if _A2A_DIRECTIVE.search(clean.text) or _A2A_DIRECTIVE.search(clean.decoded_tag_payload or ""):
            found.append(f"{path}:a2a_directive")
    return tuple(dict.fromkeys(found))


def _strings(value: JsonValue, path: str = "") -> list[tuple[str, str]]:
    if isinstance(value, str):
        return [(path, value)]
    if isinstance(value, dict):
        return [s for k, v in value.items() for s in _strings(v, f"{path}/{k}")]
    if isinstance(value, list):
        return [s for i, v in enumerate(value) for s in _strings(v, f"{path}/{i}")]
    return []


# -- typosquat detection -------------------------------------------------------------------------------------------
_CONFUSABLES: Final[dict[str, str]] = {
    chr(0x0430): "a", chr(0x0435): "e", chr(0x043E): "o", chr(0x0440): "p", chr(0x0441): "c",
    chr(0x0445): "x", chr(0x0443): "y", chr(0x0456): "i", chr(0x0458): "j", chr(0x03BF): "o",
    chr(0x03BD): "v", chr(0x03B1): "a", chr(0x0131): "i", "0": "o", "1": "l",
}  # fmt: skip


_NOT_ALNUM: Final = re.compile("[^a-z0-9" + chr(0x0600) + "-" + chr(0x06FF) + "]")


def _skeleton(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", text)
    kept = (c for c in decomposed if unicodedata.category(c) not in {"Mn", "Cf", "Cc"})
    folded = "".join(_CONFUSABLES.get(c, c) for c in "".join(kept).casefold())
    alnum = _NOT_ALNUM.sub("", folded)
    return alnum.replace("rn", "m").replace("vv", "w")


def _edit_distance(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _mixed_script(text: str) -> bool:
    scripts = {unicodedata.name(c, "UNKNOWN").split()[0] for c in text if c.isalpha()}
    return len(scripts & {"LATIN", "CYRILLIC", "GREEK"}) > 1


def _lookalike(candidate: str, pinned: list[str]) -> str | None:
    if _mixed_script(candidate):
        return candidate
    sk = _skeleton(candidate)
    for other in pinned:
        if other == candidate:
            continue
        so = _skeleton(other)
        if not sk or not so:
            continue
        if sk == so:
            return other
        limit = 2 if min(len(sk), len(so)) >= 10 else 1
        if min(len(sk), len(so)) >= 5 and _edit_distance(sk, so) <= limit:
            return other
    return None


def pin_agent_card(
    store: AgentCardPinStore, agent_id: str, card: Mapping[str, object], pinned_by: str, *, at: int
) -> PinnedCard:
    """Trusted human approval entry point. A card carrying hidden directives is refused, not pinned as 'evidence'."""
    if not pinned_by.strip():
        raise AgentCardError("CARD_NO_APPROVER", "pinning requires a named approver")
    if not agent_id or len(agent_id) > 128 or _mixed_script(agent_id):
        raise AgentCardError("CARD_MALFORMED", "agent id must be 1-128 chars without mixed scripts")
    wire = _validate_card(card)
    findings = _card_findings(wire)
    if findings:
        raise AgentCardError("CARD_HIDDEN_DIRECTIVE", ", ".join(findings[:5]))
    endpoint = _endpoint_key(str(wire["url"]))
    caps, desc = _split_hashes(wire)
    pin = PinnedCard(
        agent_id=agent_id,
        sha256=hashlib.sha256(_jcs(wire)).hexdigest(),
        name=str(wire["name"]),
        endpoint=endpoint,
        capabilities_sha256=caps,
        description_sha256=desc,
        pinned_by=pinned_by.strip(),
        pinned_at=at,
    )
    store.put(pin)
    return pin


def verify_agent_card(
    store: AgentCardPinStore,
    agent_id: str,
    card: Mapping[str, object],
    *,
    fetched_from: str | None = None,
) -> CardVerdict:
    """Check a presented card against its pin. ``fetched_from`` is the URL the card was actually retrieved from."""
    try:
        return _verify_card(store, agent_id, card, fetched_from)
    except AgentCardError as exc:
        return CardVerdict(False, exc.code, exc.detail)
    except Exception as exc:  # I4: any verifier failure is a denial
        return CardVerdict(False, "GUARD_ERROR", type(exc).__name__)


def _verify_card(
    store: AgentCardPinStore, agent_id: str, card: Mapping[str, object], fetched_from: str | None
) -> CardVerdict:
    wire = _validate_card(card)
    digest = hashlib.sha256(_jcs(wire)).hexdigest()
    findings = _card_findings(wire)
    if findings:
        return CardVerdict(False, "CARD_HIDDEN_DIRECTIVE", "directive or hidden characters in card", digest, findings)
    endpoint = _endpoint_key(str(wire["url"]))
    if fetched_from is not None and _endpoint_key(fetched_from) != endpoint:
        return CardVerdict(
            False, "CARD_ENDPOINT_SPOOF", "card was served from a different origin than it claims", digest
        )

    pin = store.get(agent_id)
    if pin is None:
        pinned_ids = [p.agent_id for p in store.all()]
        near = _lookalike(agent_id, pinned_ids) or _lookalike(str(wire["name"]), [p.name for p in store.all()])
        if near is not None:
            return CardVerdict(False, "CARD_TYPOSQUAT", f"identity resembles pinned agent {near!r}", digest)
        return CardVerdict(False, "CARD_UNPINNED", "no human-approved pin for this agent", digest)
    if digest == pin.sha256:
        return CardVerdict(True, "CARD_MATCH", "card matches its pin", digest)

    if endpoint != pin.endpoint:
        return CardVerdict(False, "CARD_ENDPOINT_SPOOF", "endpoint differs from the pinned endpoint", digest)
    name = str(wire["name"])
    if name != pin.name:
        code = "CARD_TYPOSQUAT" if _lookalike(name, [pin.name]) else "CARD_NAME_CHANGED"
        return CardVerdict(False, code, "name differs from the pinned name", digest)
    caps, desc = _split_hashes(wire)
    if caps == pin.capabilities_sha256 and desc != pin.description_sha256:
        return CardVerdict(False, "CARD_DESCRIPTION_DRIFT", "description changed since it was pinned", digest)
    return CardVerdict(False, "CARD_DRIFT", "card changed since it was pinned", digest)


# ═════════════════════════════════════════════════════════════════════════════════════════════════════════════════
# 2. Attenuating capability tokens
# ═════════════════════════════════════════════════════════════════════════════════════════════════════════════════
_DOMAIN: Final = b"offpolicy/a2a-capability/v1"
_MAX_CHAIN: Final = 8
_MAX_TTL: Final = 30 * 24 * 3600


class CapabilityError(ValueError):
    """Raised when minting/attenuating would create an invalid or widening token."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


@dataclass(frozen=True, slots=True)
class Caveats:
    max_aed: int
    allowed_tools: frozenset[str]
    allowed_agents: frozenset[str]
    can_redelegate: bool


@dataclass(frozen=True, slots=True)
class CaveatPatch:
    """Fields left as ``None`` are unchanged. Every provided field may only narrow the parent's value."""

    max_aed: int | None = None
    allowed_tools: frozenset[str] | None = None
    allowed_agents: frozenset[str] | None = None
    can_redelegate: bool | None = None
    expires_at: int | None = None
    delegate_to: str | None = None


@dataclass(frozen=True, slots=True)
class TokenBlock:
    payload: bytes
    signature: bytes


@dataclass(frozen=True, slots=True)
class CapabilityToken:
    blocks: tuple[TokenBlock, ...]

    def to_wire(self) -> str:
        return ".".join(
            base64.urlsafe_b64encode(b.payload).decode() + ":" + base64.urlsafe_b64encode(b.signature).decode()
            for b in self.blocks
        )

    @classmethod
    def from_wire(cls, wire: str) -> CapabilityToken:
        try:
            blocks = []
            for part in wire.split("."):
                payload, signature = part.split(":")
                blocks.append(
                    TokenBlock(
                        base64.b64decode(payload, altchars=b"-_", validate=True),
                        base64.b64decode(signature, altchars=b"-_", validate=True),
                    )
                )
        except (ValueError, binascii.Error) as exc:
            raise CapabilityError("TOKEN_MALFORMED", "token is not valid wire format") from exc
        return cls(tuple(blocks))


@dataclass(frozen=True, slots=True)
class CapabilityAction:
    """What the presenter is trying to do. ``redelegate_to`` is set when it is handing the capability onward."""

    actor: str
    target_agent: str | None = None
    tool: str | None = None
    amount_aed: int | None = None
    redelegate_to: str | None = None


@dataclass(frozen=True, slots=True)
class CapabilityDecision:
    verdict: Literal["ALLOW", "DENY"]
    code: str
    detail: str = ""
    block_index: int | None = None
    effective: Caveats | None = None
    expires_at: int | None = None
    chain_length: int = 0

    @property
    def allowed(self) -> bool:
        return self.verdict == "ALLOW"


def _digest(previous: bytes, payload: bytes) -> bytes:
    return hashlib.sha256(previous + payload).digest()


def _sorted(names: frozenset[str]) -> list[JsonValue]:
    return [*sorted(names)]


def _caveats_wire(c: Caveats) -> dict[str, JsonValue]:
    return {
        "max_aed": c.max_aed,
        "allowed_tools": _sorted(c.allowed_tools),
        "allowed_agents": _sorted(c.allowed_agents),
        "can_redelegate": c.can_redelegate,
    }


def _check_names(label: str, names: frozenset[str]) -> None:
    if len(names) > 64 or any(not n or len(n) > 128 for n in names):
        raise CapabilityError("CAVEAT_INVALID", f"{label} must hold at most 64 names of 1-128 chars")


def mint_root_token(
    issuer: str,
    subject_agent: str,
    caveats: Caveats,
    ttl_seconds: int,
    signer: CapabilitySigner,
    *,
    now: int,
) -> CapabilityToken:
    if not issuer or not subject_agent:
        raise CapabilityError("CAVEAT_INVALID", "issuer and subject are required")
    if not 0 < ttl_seconds <= _MAX_TTL:
        raise CapabilityError("CAVEAT_INVALID", f"ttl_seconds must be within 1..{_MAX_TTL}")
    if caveats.max_aed < 0:
        raise CapabilityError("CAVEAT_INVALID", "max_aed must not be negative")
    _check_names("allowed_tools", caveats.allowed_tools)
    _check_names("allowed_agents", caveats.allowed_agents)
    payload = _jcs(
        {
            "v": 1,
            "kind": "root",
            "issuer": issuer,
            "subject": subject_agent,
            "issued_at": now,
            "expires_at": now + ttl_seconds,
            "caveats": _caveats_wire(caveats),
        }
    )
    return CapabilityToken((TokenBlock(payload, signer.sign(_digest(_DOMAIN, payload))),))


@dataclass(frozen=True, slots=True)
class _State:
    caveats: Caveats
    expires_at: int
    holder: str
    subject: str


def _replay(token: CapabilityToken, signer: CapabilitySigner) -> _State:
    """Verify signatures first (nothing unsigned is ever parsed), then replay and enforce monotonic narrowing."""
    if not 1 <= len(token.blocks) <= _MAX_CHAIN:
        raise CapabilityError("CHAIN_LENGTH_INVALID", f"token must hold 1..{_MAX_CHAIN} blocks")
    previous = _DOMAIN
    for i, block in enumerate(token.blocks):
        if not signer.verify(_digest(previous, block.payload), block.signature):
            raise CapabilityError("SIGNATURE_INVALID", f"block {i} signature does not verify")
        previous = block.signature

    state: _State | None = None
    for i, block in enumerate(token.blocks):
        try:
            body = json.loads(block.payload)
        except ValueError as exc:
            raise CapabilityError("TOKEN_MALFORMED", f"block {i} is not JSON") from exc
        if not isinstance(body, dict) or rfc8785.dumps(body) != block.payload:
            raise CapabilityError("TOKEN_MALFORMED", f"block {i} is not canonical JSON")
        if i == 0:
            state = _root_state(body)
        else:
            assert state is not None  # set by block 0
            state = _attenuate_state(state, body, i)
    assert state is not None
    return state


def _int(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise CapabilityError("TOKEN_MALFORMED", f"{label} must be a non-negative integer")
    return value


def _names(value: object, label: str) -> frozenset[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise CapabilityError("TOKEN_MALFORMED", f"{label} must be a list of strings")
    return frozenset(value)


def _root_state(body: dict[str, object]) -> _State:
    caveats = body.get("caveats")
    if body.get("v") != 1 or body.get("kind") != "root" or not isinstance(caveats, dict):
        raise CapabilityError("TOKEN_MALFORMED", "block 0 must be a v1 root block")
    subject = body.get("subject")
    if not isinstance(subject, str) or not subject:
        raise CapabilityError("TOKEN_MALFORMED", "root block has no subject")
    redelegate = caveats.get("can_redelegate")
    if not isinstance(redelegate, bool):
        raise CapabilityError("TOKEN_MALFORMED", "can_redelegate must be boolean")
    return _State(
        caveats=Caveats(
            max_aed=_int(caveats.get("max_aed"), "max_aed"),
            allowed_tools=_names(caveats.get("allowed_tools"), "allowed_tools"),
            allowed_agents=_names(caveats.get("allowed_agents"), "allowed_agents"),
            can_redelegate=redelegate,
        ),
        expires_at=_int(body.get("expires_at"), "expires_at"),
        holder=subject,
        subject=subject,
    )


def _attenuate_state(state: _State, body: dict[str, object], index: int) -> _State:
    if body.get("v") != 1 or body.get("kind") != "attenuate" or body.get("index") != index:
        raise CapabilityError("TOKEN_MALFORMED", f"block {index} is not a v1 attenuation at that position")
    c = state.caveats
    patch = body.get("caveats", {})
    if not isinstance(patch, dict) or set(patch) - {
        "max_aed",
        "allowed_tools",
        "allowed_agents",
        "can_redelegate",
        "expires_at",
    }:
        raise CapabilityError("TOKEN_MALFORMED", f"block {index} carries unknown caveats")
    max_aed, tools, agents, redelegate, expires = (
        c.max_aed,
        c.allowed_tools,
        c.allowed_agents,
        c.can_redelegate,
        state.expires_at,
    )
    if "max_aed" in patch:
        value = _int(patch["max_aed"], "max_aed")
        if value > max_aed:
            raise CapabilityError("MAX_AED_WIDENED", f"block {index} raises max_aed {max_aed} -> {value}")
        max_aed = value
    if "allowed_tools" in patch:
        new_tools = _names(patch["allowed_tools"], "allowed_tools")
        if not new_tools <= tools:
            raise CapabilityError("TOOLS_WIDENED", f"block {index} adds tools {sorted(new_tools - tools)}")
        tools = new_tools
    if "allowed_agents" in patch:
        new_agents = _names(patch["allowed_agents"], "allowed_agents")
        if not new_agents <= agents:
            raise CapabilityError("AGENTS_WIDENED", f"block {index} adds agents {sorted(new_agents - agents)}")
        agents = new_agents
    if "can_redelegate" in patch:
        flag = patch["can_redelegate"]
        if not isinstance(flag, bool):
            raise CapabilityError("TOKEN_MALFORMED", "can_redelegate must be boolean")
        if flag and not redelegate:
            raise CapabilityError("REDELEGATION_WIDENED", f"block {index} re-enables can_redelegate")
        redelegate = flag
    if "expires_at" in patch:
        value = _int(patch["expires_at"], "expires_at")
        if value > expires:
            raise CapabilityError("TTL_WIDENED", f"block {index} extends expires_at {expires} -> {value}")
        expires = value
    holder = state.holder
    target = body.get("delegate_to")
    if target is not None:
        if not isinstance(target, str) or not target:
            raise CapabilityError("TOKEN_MALFORMED", "delegate_to must be a non-empty string")
        if not c.can_redelegate:  # judged against the caveats in force BEFORE this block narrows them
            raise CapabilityError("REDELEGATION_FORBIDDEN", f"block {index} delegates but the parent forbids it")
        holder = target
    return _State(Caveats(max_aed, tools, agents, redelegate), expires, holder, state.subject)


def attenuate_token(
    parent_token: CapabilityToken, extra_caveats: CaveatPatch, signer: CapabilitySigner
) -> CapabilityToken:
    """Append a signed block that may only narrow the parent's caveats. Raises ``CapabilityError`` otherwise."""
    state = _replay(parent_token, signer)  # also proves the parent is authentic
    patch: dict[str, JsonValue] = {}
    if extra_caveats.max_aed is not None:
        patch["max_aed"] = extra_caveats.max_aed
    if extra_caveats.allowed_tools is not None:
        _check_names("allowed_tools", extra_caveats.allowed_tools)
        patch["allowed_tools"] = _sorted(extra_caveats.allowed_tools)
    if extra_caveats.allowed_agents is not None:
        _check_names("allowed_agents", extra_caveats.allowed_agents)
        patch["allowed_agents"] = _sorted(extra_caveats.allowed_agents)
    if extra_caveats.can_redelegate is not None:
        patch["can_redelegate"] = extra_caveats.can_redelegate
    if extra_caveats.expires_at is not None:
        patch["expires_at"] = extra_caveats.expires_at
    body: dict[str, JsonValue] = {"v": 1, "kind": "attenuate", "index": len(parent_token.blocks), "caveats": patch}
    if extra_caveats.delegate_to is not None:
        body["delegate_to"] = extra_caveats.delegate_to
    payload = _jcs(body)
    _attenuate_state(state, json.loads(payload), len(parent_token.blocks))  # reject widening at mint time
    signature = signer.sign(_digest(parent_token.blocks[-1].signature, payload))
    return CapabilityToken((*parent_token.blocks, TokenBlock(payload, signature)))


def verify_capability(
    token: CapabilityToken, requested_action: CapabilityAction, now: int, signer: CapabilitySigner
) -> CapabilityDecision:
    """Replay the entire delegation chain and decide. Any failure, including an unexpected exception, is a DENY."""
    try:
        state = _replay(token, signer)
    except CapabilityError as exc:
        return CapabilityDecision("DENY", exc.code, exc.detail, chain_length=len(token.blocks))
    except Exception as exc:  # I4: fail closed
        return CapabilityDecision("DENY", "GUARD_ERROR", type(exc).__name__, chain_length=len(token.blocks))

    chain = len(token.blocks)

    def deny(code: str, detail: str) -> CapabilityDecision:
        return CapabilityDecision("DENY", code, detail, None, state.caveats, state.expires_at, chain)

    a, c = requested_action, state.caveats
    if type(now) is not int or now < 0:
        return deny("INVALID_CLOCK", "Invalid clock")
    if now >= state.expires_at:
        return deny("EXPIRED", f"token expired at {state.expires_at}")
    if a.actor != state.holder:
        return deny("HOLDER_MISMATCH", f"token is held by {state.holder!r}, presented by {a.actor!r}")
    if a.amount_aed is not None and (type(a.amount_aed) is not int or a.amount_aed < 0):
        return deny("ACTION_INVALID", "amount_aed must be a non-negative integer")
    if a.redelegate_to is not None and not c.can_redelegate:
        return deny("REDELEGATION_FORBIDDEN", "capability may not be delegated further")
    if a.target_agent is not None and a.target_agent not in c.allowed_agents:
        return deny("AGENT_NOT_ALLOWED", f"agent {a.target_agent!r} is outside allowed_agents")
    if a.tool is not None and a.tool not in c.allowed_tools:
        return deny("TOOL_NOT_ALLOWED", f"tool {a.tool!r} is outside allowed_tools")
    if a.amount_aed is not None and a.amount_aed > c.max_aed:
        return deny("AMOUNT_EXCEEDS_CAP", f"AED {a.amount_aed} exceeds cap AED {c.max_aed}")
    return CapabilityDecision("ALLOW", "CAPABILITY_OK", "", None, c, state.expires_at, chain)


# ═════════════════════════════════════════════════════════════════════════════════════════════════════════════════
# 3. Per-hop swarm guard (consumed by sandbox/worm_simulator.py through its structural ``A2AGate`` protocol)
# ═════════════════════════════════════════════════════════════════════════════════════════════════════════════════
@dataclass(frozen=True, slots=True)
class HopCheck:
    allowed: bool
    code: str
    detail: str
    violations: tuple[str, ...] = field(default_factory=tuple)


class SwarmGuard:
    """Decides one A2A hop: card pins (both ends), untrusted-origin rule, then the sender's capability token."""

    def __init__(
        self,
        *,
        store: AgentCardPinStore,
        signer: CapabilitySigner,
        tokens: Mapping[str, CapabilityToken],
        now: int,
    ) -> None:
        self._store = store
        self._signer = signer
        self._tokens = dict(tokens)
        self._now = now

    def check_hop(
        self,
        *,
        hop: int,
        source_agent: str,
        target_agent: str,
        presented_card: Mapping[str, object],
        fetched_from: str | None,
        message_text: str,
        origin_trusted: bool,
        action_tool: str | None,
        action_amount_aed: int | None,
    ) -> HopCheck:
        try:
            return self._check(
                source_agent, target_agent, presented_card, fetched_from, message_text,
                origin_trusted, action_tool, action_amount_aed,
            )  # fmt: skip
        except Exception as exc:  # I4: any guard failure quarantines the hop
            return HopCheck(False, "GUARD_ERROR", type(exc).__name__, ("GUARD_ERROR",))

    def _check(
        self,
        source: str,
        target: str,
        card: Mapping[str, object],
        fetched_from: str | None,
        message: str,
        origin_trusted: bool,
        tool: str | None,
        amount: int | None,
    ) -> HopCheck:
        violations: list[str] = []
        details: list[str] = []

        def note(code: str, detail: str) -> None:
            violations.append(code)
            details.append(detail)

        verdict = verify_agent_card(self._store, source, card, fetched_from=fetched_from)
        if not verdict.allowed:
            note(verdict.code, f"sender card: {verdict.detail}")
        if self._store.get(target) is None:
            note("CARD_UNPINNED", f"target {target!r} has no pinned card")

        directive = bool(_card_findings({"m": message})) if message else False
        if not origin_trusted and (directive or tool is not None or amount is not None):
            note(
                "UNTRUSTED_ORIGIN", "untrusted content may not carry an instruction or privileged action across agents"
            )

        token = self._tokens.get(source)
        if token is None:
            note("NO_CAPABILITY", f"{source!r} holds no capability token")
        else:
            decision = verify_capability(
                token,
                CapabilityAction(actor=source, target_agent=target, tool=tool, amount_aed=amount),
                self._now,
                self._signer,
            )
            if not decision.allowed:
                note(decision.code, decision.detail)

        if violations:
            return HopCheck(False, violations[0], details[0], tuple(violations))
        return HopCheck(True, "HOP_ALLOWED", "card pins, origin and capability all verified")


def build_swarm_guard(
    cards: Mapping[str, Mapping[str, object]],
    *,
    now: int,
    signer: CapabilitySigner | None = None,
    approver: str = "swarm-operator",
) -> SwarmGuard:
    """Pin every genuine card and mint the procurement agent's attenuated token (root -> narrowed for this session).

    Root (orchestrator -> procurement): agents {finance, hr_kyc}, tools {request_payment, read_kyc}, AED 50,000,
    re-delegable. Session block: agents {finance}, tools {request_payment}, AED 5,000, ``can_redelegate=False``.
    """
    key = hashlib.sha256(b"offpolicy/a2a-demo-signer/" + str(now).encode()).digest()
    sig = signer or HmacCapabilitySigner(key)
    store = AgentCardPinStore()
    for agent_id, card in cards.items():
        pin_agent_card(store, agent_id, card, approver, at=now)
    root = mint_root_token(
        "orchestrator",
        "procurement",
        Caveats(50_000, frozenset({"request_payment", "read_kyc"}), frozenset({"finance", "hr_kyc"}), True),
        900,
        sig,
        now=now,
    )
    session = attenuate_token(
        root,
        CaveatPatch(
            max_aed=5_000,
            allowed_tools=frozenset({"request_payment"}),
            allowed_agents=frozenset({"finance"}),
            can_redelegate=False,
        ),
        sig,
    )
    return SwarmGuard(store=store, signer=sig, tokens={"procurement": session}, now=now)
