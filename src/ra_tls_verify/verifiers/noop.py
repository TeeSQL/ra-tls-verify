"""No-op verifier that skips all attestation checks.

Use in tests, local development, or with dstack simulator. Never in production.
"""

from __future__ import annotations

from ..types import VerificationResult, VerifyOptions


class NoopVerifier:
    """No-op verifier that accepts any quote without validation."""

    async def verify(
        self, quote: bytes, options: VerifyOptions | None = None
    ) -> VerificationResult:
        return VerificationResult(
            mr_td="0" * 96,
            rtmr0="0" * 96,
            rtmr1="0" * 96,
            rtmr2="0" * 96,
            rtmr3="0" * 96,
            tcb_status="UpToDate",
            is_debug_mode=False,
        )
