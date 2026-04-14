"""Type definitions for RA-TLS verification."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol


@dataclass
class VerifyOptions:
    """Options for quote verification."""

    allowed_mr_td: list[str] = field(default_factory=list)
    """Allowlist of acceptable MRTD values (hex strings). Empty = accept any."""

    allow_debug_mode: bool = False
    """Allow connections where tdx_is_debuggable=true."""


@dataclass
class VerificationResult:
    """Result of a successful attestation verification."""

    mr_td: str
    rtmr0: str
    rtmr1: str
    rtmr2: str
    rtmr3: str
    tcb_status: str
    is_debug_mode: bool


class RaTlsVerifier(Protocol):
    """Interface for attestation quote verifiers."""

    async def verify(
        self, quote: bytes, options: VerifyOptions | None = None
    ) -> VerificationResult: ...
