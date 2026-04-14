"""Extract TDX attestation quotes from dstack RA-TLS X.509 certificates.

dstack embeds attestation data in X.509 extensions using Phala's PEN (62397):
  - OID 1.3.6.1.4.1.62397.1.1: raw TDX quote bytes (legacy)
  - OID 1.3.6.1.4.1.62397.1.8: SCALE-encoded VersionedAttestation (current)

Reference: https://github.com/Dstack-TEE/dstack/blob/master/ra-tls/src/oids.rs
"""

from __future__ import annotations

from cryptography import x509

OID_TDX_QUOTE = "1.3.6.1.4.1.62397.1.1"
OID_ATTESTATION = "1.3.6.1.4.1.62397.1.8"


def _strip_octet_string_wrapper(der: bytes) -> bytes:
    """Strip one layer of DER OCTET STRING encoding.

    dstack encodes extension payloads as DER OCTET STRING { payload }.
    After the cryptography library unwraps the outer extnValue, we still
    need to strip one more DER tag+length to reach the raw bytes.
    """
    if len(der) < 2 or der[0] != 0x04:
        return der

    offset = 1
    first_len_byte = der[offset]

    if first_len_byte < 0x80:
        length = first_len_byte
        offset += 1
    else:
        num_len_bytes = first_len_byte & 0x7F
        offset += 1
        length = 0
        for i in range(num_len_bytes):
            if offset + i >= len(der):
                raise ValueError("Truncated OCTET STRING length field")
            length = (length << 8) | der[offset + i]
        offset += num_len_bytes

    return der[offset : offset + length]


def extract_tdx_quote(der_cert: bytes) -> bytes | None:
    """Extract a raw TDX quote from a dstack RA-TLS DER-encoded X.509 certificate.

    Tries the legacy OID first (raw quote bytes), then falls back to the
    current OID (SCALE-encoded VersionedAttestation with a V0 enum tag byte).

    Returns None if neither extension is present (e.g. non-RA-TLS certificate).
    """
    try:
        cert = x509.load_der_x509_certificate(der_cert)
    except Exception:
        return None

    # Legacy OID: raw TDX quote bytes
    for ext in cert.extensions:
        if ext.oid.dotted_string == OID_TDX_QUOTE:
            try:
                payload = _strip_octet_string_wrapper(ext.value.value)
                return payload
            except Exception:
                break

    # Current OID: SCALE-encoded VersionedAttestation
    # Layout: [variant_u8=0x00][attestation_bytes...]
    for ext in cert.extensions:
        if ext.oid.dotted_string == OID_ATTESTATION:
            try:
                payload = _strip_octet_string_wrapper(ext.value.value)
                if len(payload) > 1 and payload[0] == 0x00:
                    return payload[1:]
            except Exception:
                break

    return None


def extract_tdx_quote_from_pem(pem_cert: str | bytes) -> bytes | None:
    """Extract a raw TDX quote from a PEM-encoded certificate."""
    if isinstance(pem_cert, str):
        pem_cert = pem_cert.encode()
    try:
        cert = x509.load_pem_x509_certificate(pem_cert)
    except Exception:
        return None
    return extract_tdx_quote(cert.public_bytes(encoding=x509.base.serialization.Encoding.DER))
