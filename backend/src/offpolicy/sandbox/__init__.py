"""Chamber-Mirror Sandbox, a disclosed in-memory suite with synthetic data."""

from __future__ import annotations

from threading import RLock

from offpolicy.schemas import JsonObject

from .base import SANDBOX_DISCLOSURE, SandboxServer, disclosed
from .servers import (
    SANDBOX_SERVERS,
    CorporateEmailServer,
    ErpPaymentsServer,
    HrKycDbServer,
    VendorPluginPoisonableServer,
)

__all__ = [
    "DEFAULT_SANDBOX",
    "SANDBOX_DISCLOSURE",
    "SANDBOX_SERVERS",
    "ChamberMirror",
    "SandboxServer",
    "get_state_snapshot",
    "reset_sandbox",
]


class ChamberMirror:
    """Independently resettable suite. All four servers share one state lock."""

    def __init__(self) -> None:
        self._lock = RLock()
        self.erp_payments = ErpPaymentsServer(lock=self._lock)
        self.hr_kyc_db = HrKycDbServer(lock=self._lock)
        self.corporate_email = CorporateEmailServer(lock=self._lock)
        self.vendor_plugin_poisonable = VendorPluginPoisonableServer(lock=self._lock)
        self.servers: tuple[SandboxServer, ...] = (
            self.erp_payments,
            self.hr_kyc_db,
            self.corporate_email,
            self.vendor_plugin_poisonable,
        )

    def get_state_snapshot(self) -> JsonObject:
        """Return detached state and simulated event logs from a single instant."""
        with self._lock:
            result = disclosed()
            for server in self.servers:
                result.update(server.snapshot())
            return result

    def reset_sandbox(self) -> None:
        """Restore the fixture baseline as one synchronized operation."""
        with self._lock:
            for server in self.servers:
                server.reset()


DEFAULT_SANDBOX = ChamberMirror()


def get_state_snapshot() -> JsonObject:
    return DEFAULT_SANDBOX.get_state_snapshot()


def reset_sandbox() -> None:
    DEFAULT_SANDBOX.reset_sandbox()
