"""Intel Trust Authority attestation verifier.

Verifies TDX quotes via the Intel Trust Authority REST API.
Register at https://portal.trustauthority.intel.com
"""

from __future__ import annotations

import base64
import os

import httpx
import jwt

from ..types import VerificationResult, VerifyOptions

ITA_BASE_US = "https://api.trustauthority.intel.com"
ITA_BASE_EU = "https://api.eu.trustauthority.intel.com"

ACCEPTABLE_TCB_STATUSES = {"UpToDate", "SWHardeningNeeded"}


class IntelApiVerifier:
    """Verifies TDX attestation quotes via Intel Trust Authority."""

    def __init__(
        self,
        api_key: str | None = None,
        region: str = "us",
        base_url: str | None = None,
    ):
        self._api_key = api_key or os.environ.get("INTEL_TRUST_AUTHORITY_API_KEY")
        if not self._api_key:
            raise ValueError(
                "Intel Trust Authority API key required. "
                "Pass api_key or set INTEL_TRUST_AUTHORITY_API_KEY env var. "
                "Register at https://portal.trustauthority.intel.com"
            )
        if base_url:
            self._base_url = base_url
        elif region == "eu":
            self._base_url = ITA_BASE_EU
        else:
            self._base_url = ITA_BASE_US

    async def verify(
        self, quote: bytes, options: VerifyOptions | None = None
    ) -> VerificationResult:
        options = options or VerifyOptions()
        token = await self._fetch_attestation_token(quote)
        return await self._validate_token(token, options)

    async def _fetch_attestation_token(self, quote: bytes) -> str:
        async with httpx.AsyncClient() as client:
            response = await client.post(
                f"{self._base_url}/appraisal/v2/attest",
                headers={
                    "x-api-key": self._api_key,
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
                json={
                    "quote": base64.b64encode(quote).decode(),
                    "token_signing_alg": "PS384",
                },
                timeout=30.0,
            )

        if response.status_code != 200:
            raise RuntimeError(
                f"Intel Trust Authority returned {response.status_code}: {response.text}"
            )

        data = response.json()
        if "token" not in data:
            raise RuntimeError("Intel Trust Authority response missing token field")
        return data["token"]

    async def _validate_token(
        self, token: str, options: VerifyOptions
    ) -> VerificationResult:
        header = jwt.get_unverified_header(token)

        jku = header.get("jku")
        if not jku:
            raise RuntimeError("Attestation token missing jku header")
        kid = header.get("kid")
        if not kid:
            raise RuntimeError("Attestation token missing kid header")

        # Fetch Intel's signing keys
        jwks_client = jwt.PyJWKClient(jku)
        signing_key = jwks_client.get_signing_key(kid)

        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=["PS384", "RS256"],
            options={"verify_aud": False},
        )

        # Debug mode check
        is_debug = claims.get("tdx_is_debuggable", False) or claims.get(
            "tdx_td_attributes_debug", False
        )
        if is_debug and not options.allow_debug_mode:
            raise RuntimeError(
                "TDX TD is in debug mode. Debug TDs have no confidentiality guarantees. "
                "Set allow_debug_mode=True to override (not recommended for production)."
            )

        # TCB status check
        tcb_status = claims.get("attester_tcb_status", "Unknown")
        if tcb_status not in ACCEPTABLE_TCB_STATUSES:
            raise RuntimeError(
                f'Unacceptable TCB status: "{tcb_status}". '
                f"Acceptable: {', '.join(sorted(ACCEPTABLE_TCB_STATUSES))}. "
                "Update platform firmware/microcode or check Intel's advisory."
            )

        mr_td = claims.get("tdx_mrtd", "").lower().removeprefix("0x")

        # MRTD allowlist check
        if options.allowed_mr_td:
            allowlist = [s.lower().removeprefix("0x") for s in options.allowed_mr_td]
            if mr_td not in allowlist:
                raise RuntimeError(
                    f'MRTD "{mr_td}" is not in the allowlist. '
                    "Update allowed_mr_td if you intentionally upgraded the CVM image."
                )

        return VerificationResult(
            mr_td=mr_td,
            rtmr0=claims.get("tdx_rtmr0", "").lower(),
            rtmr1=claims.get("tdx_rtmr1", "").lower(),
            rtmr2=claims.get("tdx_rtmr2", "").lower(),
            rtmr3=claims.get("tdx_rtmr3", "").lower(),
            tcb_status=tcb_status,
            is_debug_mode=is_debug,
        )
