"""
Trust in Step CA's TLS endpoint, pinned to the SHA-256 fingerprint of its root certificate.

The fingerprint comes from STEPCA_FINGERPRINT when set. Otherwise it is pinned on
first contact (trust on first use) and stored in the database, so every later connection is
verified against the same root.
"""
import asyncio
import ssl
from typing import Optional

import httpx
import structlog
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding

from ..config import STEPCA_URL, STEPCA_FINGERPRINT, LOG_NAME

logger = structlog.stdlib.get_logger(LOG_NAME)

_context: Optional[ssl.SSLContext] = None
_root_pem: Optional[str] = None


# OpenSSL's codes for a chain that doesn't lead to a trusted root. Others, such as an expired certificate or another hostname,
# say nothing about the root
_UNKNOWN_ROOT = {18, 19, 20, 21}


class StepCARootMismatch(RuntimeError):
    """What answers at STEPCA_URL isn't the CA with the pinned root."""


def _stored_fingerprint() -> Optional[str]:
    from ..internal.settings import get_setting, SETTING_STEPCA_ROOT

    stored = get_setting(SETTING_STEPCA_ROOT)
    return stored["fingerprint"] if stored else None


def _store_fingerprint(fingerprint: str) -> str:
    from ..internal.settings import set_setting_if_absent, SETTING_STEPCA_ROOT

    # another process may have pinned a root concurrently; the first one wins
    return set_setting_if_absent(SETTING_STEPCA_ROOT, {"fingerprint": fingerprint})["fingerprint"]


def _fingerprint(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()


async def _pin_on_first_use() -> str:
    async with httpx.AsyncClient(verify=False) as client:
        res = await client.get(STEPCA_URL + "/roots.pem")
        res.raise_for_status()

    roots = x509.load_pem_x509_certificates(res.content)

    if not roots:
        raise RuntimeError("Step CA did not return any root certificate.")

    fingerprint = await asyncio.to_thread(_store_fingerprint, _fingerprint(roots[0]))
    logger.warning("Pinned Step CA root certificate on first use. Compare this fingerprint with the one "
                   "printed by Step CA, or set STEPCA_FINGERPRINT explicitly.",
                   fingerprint=fingerprint, subject=roots[0].subject.rfc4514_string())
    return fingerprint


def _is_step_ca_error(res: httpx.Response) -> bool:
    """And not one of a reverse proxy in front of it, which may answer so while Step CA is down."""
    try:
        return res.json()["status"] == res.status_code
    except (ValueError, KeyError, TypeError):
        return False


async def _fetch_root(fingerprint: str) -> str:
    # the response is verified against the fingerprint itself, so TLS verification isn't needed here
    async with httpx.AsyncClient(verify=False) as client:
        res = await client.get(f"{STEPCA_URL}/root/{fingerprint}")

    if res.status_code == 404 and _is_step_ca_error(res):
        raise StepCARootMismatch(f"Step CA has no root with the fingerprint {fingerprint}.")

    res.raise_for_status()

    cert = x509.load_pem_x509_certificate(res.json()["ca"].encode("ascii"))

    if _fingerprint(cert) != fingerprint.lower():
        raise StepCARootMismatch(f"Mismatched Step CA root fingerprint. Expected: {fingerprint.lower()}, "
                                 f"actual: {_fingerprint(cert)}")

    return cert.public_bytes(Encoding.PEM).decode("ascii")


async def get_step_ca_verify() -> ssl.SSLContext:
    """SSL context for httpx (verify=...) that trusts only Step CA's pinned root."""
    global _context, _root_pem

    if _context is not None:
        return _context

    pinned: Optional[str] = STEPCA_FINGERPRINT or await asyncio.to_thread(_stored_fingerprint)
    fingerprint = pinned or await _pin_on_first_use()

    root_pem = await _fetch_root(fingerprint)
    context = ssl.create_default_context(cadata=root_pem)

    _root_pem = root_pem
    _context = context
    return context


async def get_step_ca_root_pem() -> str:
    await get_step_ca_verify()
    assert _root_pem
    return _root_pem


def is_root_mismatch(error: Optional[BaseException]) -> bool:
    """Whether a connection failed because of Step CA's root, and not because Step CA can't be reached at the moment."""
    while error:
        if isinstance(error, StepCARootMismatch) or (isinstance(error, ssl.SSLCertVerificationError)
                                                     and error.verify_code in _UNKNOWN_ROOT):
            return True

        error = error.__cause__ or error.__context__

    return False


async def write_ca_bundle(directory: str) -> None:
    """
    Write Step CA's certificates for the reverse proxy, fetched over the pinned connection:
    root.pem (the pinned root), roots.pem (all roots) and intermediates.pem.
    """
    import os

    context = await get_step_ca_verify()
    files = {"root.pem": await get_step_ca_root_pem()}

    async with httpx.AsyncClient(verify=context, timeout=10) as client:
        for name, path in (("roots.pem", "/roots.pem"), ("intermediates.pem", "/intermediates.pem")):
            res = await client.get(STEPCA_URL + path)
            res.raise_for_status()
            files[name] = res.text

    os.makedirs(directory, exist_ok=True)

    for name, content in files.items():
        tmp = os.path.join(directory, f".{name}.tmp")

        with open(tmp, "w") as f:
            f.write(content)

        os.chmod(tmp, 0o644)
        os.replace(tmp, os.path.join(directory, name))
