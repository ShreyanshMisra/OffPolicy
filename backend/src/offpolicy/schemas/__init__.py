"""offpolicy.schemas — the canonical contract layer (single source of truth).

Every backend module codes against these Pydantic v2 models; the React frontend consumes
them via generated TypeScript (`make sync-types` → apps/web/src/types/api.generated.ts).

⚠️  Breaking changes require an ADR in docs/governance/DECISION_LOG.md (AGENTS.md §3).
"""

from .common import *  # noqa: F403
from .compliance import *  # noqa: F403
from .events import *  # noqa: F403
from .ifc import *  # noqa: F403
from .mcp import *  # noqa: F403
from .policy import *  # noqa: F403
from .redteam import *  # noqa: F403

SCHEMAS_VERSION = "0.1.0"
