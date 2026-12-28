"""
The address of Step CA's CRL, which is a part of every certificate and can't be changed there any more. It has the issuer's key
identifier in it, the same as in the certificates' Authority Key Identifier:

    <TINYPKI_CRL_URL>/<key identifier>.crl

So the CRL of a CA that takes over later has another address, and the one of the CA before can still be published at its own. The key and
not the certificate, because a CRL counts for all certificates that were signed with the key, also after the CA's certificate is renewed.
"""
from functools import lru_cache
from typing import Optional

from cryptography import x509

from ..config import TINYPKI_CRL_URL


@lru_cache(maxsize=2)
def crl_issuer(crl_der: bytes) -> str:
    """The key identifier of the CA that signed the CRL, in hexadecimal. Step CA's always have one."""
    identifier = x509.load_der_x509_crl(crl_der).extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value.key_identifier

    if not identifier:
        raise ValueError("the CRL doesn't say which key it was signed with")

    return identifier.hex()


def crl_url(crl_der: bytes) -> Optional[str]:
    """Where this CRL is published, and its certificates have to say that it is."""
    return f"{TINYPKI_CRL_URL}/{crl_issuer(crl_der)}.crl" if TINYPKI_CRL_URL else None


def crl_idp_urls(crl_der: bytes) -> list[str]:
    """URLs a CRL names as its Issuing Distribution Point. Certificates have to use one of them, if there are any."""
    try:
        idp = x509.load_der_x509_crl(crl_der).extensions.get_extension_for_class(x509.IssuingDistributionPoint).value
    except x509.ExtensionNotFound:
        return []

    return [n.value for n in (idp.full_name or []) if isinstance(n, x509.UniformResourceIdentifier)]
